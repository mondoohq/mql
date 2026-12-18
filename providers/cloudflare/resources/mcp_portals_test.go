// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a portal with one OAuth server whose tool is disabled on the
// portal and whose prompt sets availability only on the server; no target
// showed this. Field names follow cloudflare-go's
// AccessAIControlMcpPortalListResponse tags.
const mcpPortalsBody = `{"success":true,"errors":[],"messages":[],"result":[
	{"id":"portal-1","name":"Engineering","hostname":"mcp.example.com","description":"Tools",
	 "code_mode":"enforced","secure_web_gateway":true,
	 "created_by":"admin@example.com","created_at":"2026-01-02T03:04:05Z",
	 "modified_by":"admin@example.com","modified_at":"2026-02-03T04:05:06Z",
	 "servers":[{"id":"srv-1","server_id":"srv-1","name":"GitHub","hostname":"https://mcp.github.example/mcp",
	   "auth_type":"oauth","on_behalf":true,"default_disabled":false,"status":"ready",
	   "last_successful_sync":"2026-03-04T05:06:07Z","tools":[],"prompts":[],
	   "updated_tools":[{"name":"delete_repo","enabled":false,"portal_enabled":false,"server_enabled":true}],
	   "updated_prompts":[{"name":"summarize","enabled":true,"server_enabled":true}]}]}
]}`

func TestMcpPortals(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/access/ai-controls/mcp/portals", testAccountID), firstPageOnly(mcpPortalsBody))

	result, err := one.mcpPortals()
	require.NoError(t, err)
	require.Len(t, result, 1)

	portal := result[0].(*mqlCloudflareOneMcpPortal)
	assert.Equal(t, "portal-1", portal.Id.Data)
	assert.Equal(t, "mcp.example.com", portal.Hostname.Data)
	assert.Equal(t, "enforced", portal.CodeMode.Data)
	assert.True(t, portal.SecureWebGateway.Data)
	assert.Equal(t, 2, int(portal.ModifiedAt.Data.Month()))

	servers, err := portal.servers()
	require.NoError(t, err)
	require.Len(t, servers, 1)
	srv := servers[0].(*mqlCloudflareOneMcpPortalServer)
	assert.Equal(t, "GitHub", srv.Name.Data)
	assert.Equal(t, "oauth", srv.AuthType.Data)
	assert.True(t, srv.OnBehalf.Data)
	assert.False(t, srv.DefaultDisabled.IsNull())
	assert.False(t, srv.DefaultDisabled.Data)
	assert.True(t, srv.SecureWebGateway.IsNull())
	assert.True(t, srv.Description.IsNull())
	assert.Equal(t, "ready", srv.Status.Data)

	tools, err := srv.tools()
	require.NoError(t, err)
	require.Len(t, tools, 1)
	tool := tools[0].(*mqlCloudflareOneMcpPortalCapability)
	assert.Equal(t, "delete_repo", tool.Name.Data)
	assert.False(t, tool.Enabled.Data)
	assert.False(t, tool.PortalEnabled.IsNull())
	assert.False(t, tool.PortalEnabled.Data)
	assert.True(t, tool.ServerEnabled.Data)

	prompts, err := srv.prompts()
	require.NoError(t, err)
	require.Len(t, prompts, 1)
	prompt := prompts[0].(*mqlCloudflareOneMcpPortalCapability)
	assert.True(t, prompt.Enabled.Data)
	assert.True(t, prompt.PortalEnabled.IsNull())
	assert.NotEqual(t, tool.MqlID(), prompt.MqlID())
}

// Synthetic: an endpoint that ignores the page parameter returns the same
// page again; the walk stops instead of looping.
func TestMcpPortalsRepeatedPage(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)
	calls := 0
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/access/ai-controls/mcp/portals", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		calls++
		jsonResponse(w, mcpPortalsBody)
	})

	result, err := one.mcpPortals()
	require.NoError(t, err)
	assert.Len(t, result, 1)
	assert.Equal(t, 2, calls)
}

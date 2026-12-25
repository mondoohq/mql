// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fetchCopilotBilling serves body from GET /orgs/{org}/copilot/billing and
// returns what getCopilotOrgBilling decodes from it.
func fetchCopilotBilling(t *testing.T, body string) *copilotOrgBilling {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.True(t, strings.HasSuffix(r.URL.Path, "/orgs/acme/copilot/billing"), r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	details, err := getCopilotOrgBilling(context.Background(), newTestGithubClient(t, srv), "acme")
	require.NoError(t, err)
	require.NotNil(t, details)
	return details
}

func TestCopilotOrgBilling_Measured(t *testing.T) {
	// Measured: GitHub REST API GET /orgs/{org}/copilot/billing on a Copilot
	// Business organization, 2026-10-28 (gh api). No copilot_chat key.
	details := fetchCopilotBilling(t, `{"seat_breakdown":{"pending_invitation":0,"pending_cancellation":0,"added_this_cycle":0,"total":0,"active_this_cycle":0,"inactive_this_cycle":0},"seat_management_setting":"unconfigured","plan_type":"business","public_code_suggestions":"block","ide_chat":"enabled","cli":"unconfigured","platform_chat":"enabled"}`)

	args := copilotArgs("acme", details)
	assert.Equal(t, "enabled", args["ideChat"].Value)
	assert.Equal(t, "enabled", args["platformChat"].Value)
	assert.Equal(t, "unconfigured", args["cli"].Value)
	assert.Equal(t, "business", args["planType"].Value)
	assert.Equal(t, "block", args["publicCodeSuggestions"].Value)
	assert.Equal(t, "unconfigured", args["seatManagementSetting"].Value)
	// The deprecated copilotChat reports the IDE chat policy rather than an empty string.
	assert.Equal(t, "enabled", args["copilotChat"].Value)
}

func TestCopilotOrgBilling_DocumentedExample(t *testing.T) {
	// Synthetic: the copilot-organization-details example from
	// github/rest-api-description (descriptions/api.github.com), with distinct
	// values per policy so a swapped key is caught.
	details := fetchCopilotBilling(t, `{
		"seat_breakdown": {"total": 12, "added_this_cycle": 9, "pending_invitation": 1, "pending_cancellation": 2, "active_this_cycle": 10, "inactive_this_cycle": 11},
		"seat_management_setting": "assign_selected",
		"ide_chat": "disabled",
		"platform_chat": "enabled",
		"cli": "unconfigured",
		"public_code_suggestions": "allow",
		"plan_type": "enterprise"
	}`)

	args := copilotArgs("acme", details)
	assert.Equal(t, "github.organization.copilot/acme", args["__id"].Value)
	assert.Equal(t, "disabled", args["ideChat"].Value)
	assert.Equal(t, "enabled", args["platformChat"].Value)
	assert.Equal(t, "unconfigured", args["cli"].Value)
	assert.Equal(t, "enterprise", args["planType"].Value)
	assert.Equal(t, "disabled", args["copilotChat"].Value)
	assert.Equal(t, "assign_selected", args["seatManagementSetting"].Value)
	assert.Equal(t, int64(12), args["seatsTotal"].Value)
	assert.Equal(t, int64(9), args["seatsAddedThisCycle"].Value)
	assert.Equal(t, int64(1), args["seatsPendingInvitation"].Value)
	assert.Equal(t, int64(2), args["seatsPendingCancellation"].Value)
	assert.Equal(t, int64(10), args["seatsActiveThisCycle"].Value)
	assert.Equal(t, int64(11), args["seatsInactiveThisCycle"].Value)
}

func TestCopilotOrgBilling_OptionalPoliciesAbsent(t *testing.T) {
	// Synthetic: only the required keys (seat_breakdown,
	// public_code_suggestions, seat_management_setting); no target showed this.
	details := fetchCopilotBilling(t, `{"seat_breakdown":{"total":3},"public_code_suggestions":"block","seat_management_setting":"assign_all"}`)

	args := copilotArgs("acme", details)
	for _, field := range []string{"ideChat", "platformChat", "cli", "planType", "copilotChat"} {
		assert.Nil(t, args[field].Value, field+" must be null when the API omits it")
	}
	assert.Equal(t, int64(3), args["seatsTotal"].Value)
}

func TestCopilotOrgBilling_LegacyCopilotChat(t *testing.T) {
	// Synthetic: a response that still carries copilot_chat alongside
	// ide_chat; no target showed this. copilot_chat wins for copilotChat.
	details := fetchCopilotBilling(t, `{"seat_breakdown":{"total":1},"public_code_suggestions":"block","seat_management_setting":"assign_all","copilot_chat":"disabled","ide_chat":"enabled"}`)

	args := copilotArgs("acme", details)
	assert.Equal(t, "disabled", args["copilotChat"].Value)
	assert.Equal(t, "enabled", args["ideChat"].Value)
}

func TestGetCopilotSpaces(t *testing.T) {
	// Synthetic: two pages, shaped after the REST reference, linked by an
	// `after` cursor. The second space leaves out every optional value.
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.True(t, strings.HasSuffix(r.URL.Path, "/orgs/acme/copilot-spaces"), r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("after") == "c1" {
			_, _ = w.Write([]byte(`{"spaces":[{"id":11,"number":2,"name":"bare"}]}`))
			return
		}
		w.Header().Set("Link", "<"+srv.URL+`/orgs/acme/copilot-spaces?after=c1>; rel="next"`)
		_, _ = w.Write([]byte(`{"spaces":[{"id":10,"number":1,"name":"docs","description":"d","base_role":"no_access",
			"general_instructions":"private","creator":{"login":"octocat","id":1},
			"created_at":"2026-10-01T09:30:00Z","updated_at":"2026-10-02T09:30:00Z"}]}`))
	}))
	t.Cleanup(srv.Close)

	spaces, err := getCopilotSpaces(context.Background(), newTestGithubClient(t, srv), "acme")
	require.NoError(t, err)
	require.Len(t, spaces, 2)
	assert.Equal(t, "octocat", spaces[0].Creator.GetLogin())
	assert.Nil(t, spaces[1].Creator)

	args := copilotSpaceArgs("acme", spaces[0])
	assert.Equal(t, "github.organization.copilotSpace/acme/1", args["__id"].Value)
	assert.Equal(t, int64(10), args["id"].Value)
	assert.Equal(t, "docs", args["name"].Value)
	assert.Equal(t, "no_access", args["baseRole"].Value)
	assert.Equal(t, time.Date(2026, 10, 1, 9, 30, 0, 0, time.UTC), args["createdAt"].Value.(*time.Time).UTC())

	args = copilotSpaceArgs("acme", spaces[1])
	for _, field := range []string{"description", "baseRole", "createdAt", "updatedAt"} {
		assert.Nil(t, args[field].Value, field)
	}
}

func TestRedactCopilotMcpConfig(t *testing.T) {
	// Synthetic: the shapes GitHub documents for the coding agent's MCP
	// configuration, with literal secrets where references belong.
	in := map[string]any{
		"mcpServers": map[string]any{
			"sentry": map[string]any{
				"type":    "local",
				"command": "npx",
				"args":    []any{"@sentry/mcp-server@latest", "--host=$SENTRY_HOST"},
				"tools":   []any{"get_issue_details"},
				"env": map[string]any{
					"SENTRY_HOST":         "COPILOT_MCP_SENTRY_HOST",
					"SENTRY_ACCESS_TOKEN": "$COPILOT_MCP_SENTRY_ACCESS_TOKEN",
					"BRACED":              "${COPILOT_MCP_BRACED}",
					"ACTIONS_STYLE":       "${{ secrets.COPILOT_MCP_ACTIONS_STYLE }}",
					"LITERAL":             "sntrys_literal-value",
					"PORT":                8080,
					"NOT_COPILOT":         "$OTHER_SECRET",
				},
			},
			"remote": map[string]any{
				"type": "http",
				"url":  "https://user:pw@mcp.example.com/mcp?region=eu&api_key=abc&zip_code=12345&token=$COPILOT_MCP_T&code=xyz",
				"headers": map[string]any{
					"Authorization": "Bearer $COPILOT_MCP_REMOTE_TOKEN",
					"X-Api-Key":     "literal-key",
					"X-Static":      "Bearer literal",
				},
				"tools": []any{"*"},
			},
			"plain": map[string]any{
				"type": "sse",
				"url":  "https://mcp.example.com/sse",
			},
		},
	}

	got := redactCopilotMcpConfig(in).(map[string]any)["mcpServers"].(map[string]any)

	sentry := got["sentry"].(map[string]any)
	assert.Equal(t, "npx", sentry["command"])
	assert.Equal(t, []any{"@sentry/mcp-server@latest", "--host=$SENTRY_HOST"}, sentry["args"])
	assert.Equal(t, []any{"get_issue_details"}, sentry["tools"])
	assert.Equal(t, map[string]any{
		"SENTRY_HOST":         "COPILOT_MCP_SENTRY_HOST",
		"SENTRY_ACCESS_TOKEN": "$COPILOT_MCP_SENTRY_ACCESS_TOKEN",
		"BRACED":              "${COPILOT_MCP_BRACED}",
		"ACTIONS_STYLE":       "${{ secrets.COPILOT_MCP_ACTIONS_STYLE }}",
		"LITERAL":             redactedMcpValue,
		"PORT":                redactedMcpValue,
		"NOT_COPILOT":         redactedMcpValue,
	}, sentry["env"])

	remote := got["remote"].(map[string]any)
	assert.Equal(t, "https://<redacted>@mcp.example.com/mcp?region=eu&api_key=<redacted>&zip_code=12345&token=$COPILOT_MCP_T&code=<redacted>", remote["url"])
	assert.Equal(t, map[string]any{
		"Authorization": "Bearer $COPILOT_MCP_REMOTE_TOKEN",
		"X-Api-Key":     redactedMcpValue,
		"X-Static":      redactedMcpValue,
	}, remote["headers"])
	assert.Equal(t, []any{"*"}, remote["tools"])

	assert.Equal(t, "https://mcp.example.com/sse", got["plain"].(map[string]any)["url"])

	// The input is not modified.
	assert.Equal(t, "sntrys_literal-value", in["mcpServers"].(map[string]any)["sentry"].(map[string]any)["env"].(map[string]any)["LITERAL"])
}

func TestRedactCopilotMcpConfig_Absent(t *testing.T) {
	// Synthetic: the API returns null when no MCP configuration is set.
	assert.Nil(t, redactCopilotMcpConfig(nil))
}

// Synthetic: shaped after the REST reference; no target had a Copilot Space.
func TestCopilotSpaceAccess(t *testing.T) {
	const space = "/api/v3/orgs/acme/copilot-spaces/1"
	runtime := runtimeOr404(t, map[string]githubReply{
		space + "/collaborators": {http.StatusOK, `{"collaborators":[
			{"actor_type":"User","role":"admin","id":4,"login":"octocat","type":"User"},
			{"actor_type":"Team","role":"reader","id":4,"name":"Sec","slug":"sec","type":"Team"}]}`},
		space + "/resources": {http.StatusOK, `{"resources":[
			{"id":1,"resource_type":"github_file","metadata":{"repository_id":77,"file_path":"README.md"},"created_at":"2026-10-01T00:00:00Z"},
			{"id":2,"resource_type":"free_text","metadata":{"name":"notes","text":"do not collect"}}]}`},
		"/api/v3/repositories/77": {http.StatusOK, `{"id":77,"name":"docs","full_name":"acme/docs"}`},
	})
	r := &mqlGithubOrganizationCopilotSpace{MqlRuntime: runtime, __id: "space", Number: setValue(int64(1))}
	r.cacheOrgLogin = "acme"

	collaborators := r.GetCollaborators()
	require.NoError(t, collaborators.Error)
	require.Len(t, collaborators.Data, 2)
	user := collaborators.Data[0].(*mqlGithubCopilotSpaceCollaborator)
	assert.Equal(t, "octocat", user.GetUser().Data.Login.Data)
	assert.True(t, user.GetTeam().IsNull())
	team := collaborators.Data[1].(*mqlGithubCopilotSpaceCollaborator)
	assert.Equal(t, "reader", team.Role.Data, "a team with the id of a user stays distinct")
	assert.Equal(t, "sec", team.GetTeam().Data.Slug.Data)
	assert.True(t, team.GetUser().IsNull())

	resources := r.GetResources()
	require.NoError(t, resources.Error)
	require.Len(t, resources.Data, 2)
	file := resources.Data[0].(*mqlGithubCopilotSpaceResource)
	assert.Equal(t, "README.md", file.FilePath.Data)
	assert.Equal(t, "acme/docs", file.GetRepository().Data.FullName.Data)
	text := resources.Data[1].(*mqlGithubCopilotSpaceResource)
	assert.Equal(t, "notes", text.Name.Data)
	assert.True(t, text.GetRepository().IsNull())
	assert.True(t, text.CreatedAt.IsNull())
}

func TestCodingAgentRepositories(t *testing.T) {
	const path = "/api/v3/orgs/acme/copilot/coding-agent/permissions"
	copilot := func(replies map[string]githubReply) *mqlGithubOrganizationCopilot {
		return &mqlGithubOrganizationCopilot{MqlRuntime: runtimeOr404(t, replies), __id: "github.organization.copilot/acme"}
	}
	// Measured: api.github.com, 2026-12-24.
	c := copilot(map[string]githubReply{path: {http.StatusOK, `{"enabled_repositories":"all"}`}})
	assert.Equal(t, "all", c.GetCodingAgentEnabledRepositories().Data)
	assert.True(t, c.GetCodingAgentSelectedRepositories().IsNull(), "all is not an empty selection")

	// Synthetic: a selection without repositories, and a refused read.
	c = copilot(map[string]githubReply{
		path:                   {http.StatusOK, `{"enabled_repositories":"selected"}`},
		path + "/repositories": {http.StatusOK, `{"total_count":0,"repositories":[]}`},
	})
	selected := c.GetCodingAgentSelectedRepositories()
	require.NoError(t, selected.Error)
	assert.False(t, selected.IsNull())
	assert.Empty(t, selected.Data)

	c = copilot(map[string]githubReply{path: {http.StatusForbidden, `{"message":"Forbidden"}`}})
	require.NoError(t, c.GetCodingAgentEnabledRepositories().Error)
	assert.True(t, c.GetCodingAgentEnabledRepositories().IsNull())
}

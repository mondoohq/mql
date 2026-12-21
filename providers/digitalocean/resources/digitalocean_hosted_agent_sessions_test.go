// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func sessionArgValues[T any](t *testing.T, mapper func(*T) (map[string]*llx.RawData, error), in *T) map[string]any {
	t.Helper()
	args, err := mapper(in)
	require.NoError(t, err)
	out := map[string]any{}
	for k, v := range args {
		out[k] = v.Value
	}
	return out
}

// Synthetic: a paused, forked session in the shape of godo's HostedAgentSession JSON, with mutability and origin reported; no live account was checked.
func TestHostedAgentSessionArgs(t *testing.T) {
	var s godo.HostedAgentSession
	require.NoError(t, json.Unmarshal([]byte(`{
		"session_id":"s-1","name":"reviewer","agent_kind":"AGENT_KIND_CLAUDE_CODE","status":"SESSION_STATUS_PAUSED",
		"pause_reason":"idle","region":"ric1","keep_warm":true,"resume_on_topoff":true,"config_drifted":true,
		"created_at":"2026-11-01T10:00:00Z","last_event_at":"2026-11-02T11:00:00Z",
		"origin":{"product":"direct","verified":true},
		"mutability":{"model":true,"env":false,"secrets":true,"tools":false,"permissions":true,"egress":false},
		"manifest":{"secret":"never"},"sandbox_id":"sbx-1","parent_session_id":"s-0","workspace_id":"w-1","config_id":"cfg-1"
	}`), &s))
	got := sessionArgValues(t, hostedAgentSessionArgs, &s)
	assert.Equal(t, "SESSION_STATUS_PAUSED", got["status"])
	assert.Equal(t, "idle", got["pauseReason"])
	assert.Equal(t, "ric1", got["region"])
	assert.Equal(t, true, got["keepWarm"])
	assert.Equal(t, true, got["resumeOnTopoffEnabled"])
	assert.Equal(t, true, got["configDrifted"])
	assert.Equal(t, true, got["modelMutable"])
	assert.Equal(t, false, got["envMutable"])
	assert.Equal(t, true, got["secretsMutable"])
	assert.Equal(t, false, got["toolsMutable"])
	assert.Equal(t, true, got["permissionsMutable"])
	assert.Equal(t, false, got["egressMutable"])
	assert.Equal(t, "direct", got["originProduct"])
	assert.Equal(t, true, got["originVerified"])
	assert.Equal(t, time.Date(2026, 11, 2, 11, 0, 0, 0, time.UTC), *got["lastEventAt"].(*time.Time))
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "never", "the manifest is not exposed")
	assert.NotContains(t, string(raw), "sbx-1")
}

// Synthetic: an older running session that reports no mutability, origin, or region; those read null, not false or empty.
func TestHostedAgentSessionArgsAbsentBlocks(t *testing.T) {
	var s godo.HostedAgentSession
	require.NoError(t, json.Unmarshal([]byte(`{"session_id":"s-2","status":"SESSION_STATUS_READY"}`), &s))
	got := sessionArgValues(t, hostedAgentSessionArgs, &s)
	for _, k := range []string{"modelMutable", "envMutable", "secretsMutable", "toolsMutable", "permissionsMutable", "egressMutable", "originVerified", "pauseReason", "region", "createdAt"} {
		assert.Nil(t, got[k], k)
	}
	assert.Equal(t, "", got["originProduct"])
	assert.Equal(t, false, got["keepWarm"])
}

// Synthetic: a template pinned by digest and one with no spec; no live account was checked.
func TestHostedAgentTemplateArgs(t *testing.T) {
	var pinned godo.HostedAgentTemplate
	require.NoError(t, json.Unmarshal([]byte(`{"template_id":"tpl-1","name":"base","status":"TEMPLATE_STATUS_READY",
		"spec":{"base_template":"coding-base","image":{"registry":"registry.example.com","repository":"team/agent","digest":"sha256:abc"}}}`), &pinned))
	got := sessionArgValues(t, hostedAgentTemplateArgs, &pinned)
	assert.Equal(t, "coding-base", got["baseTemplate"])
	assert.Equal(t, "registry.example.com", got["imageRegistry"])
	assert.Equal(t, "team/agent", got["imageRepository"])
	assert.Equal(t, "", got["imageTag"])
	assert.Equal(t, "sha256:abc", got["imageDigest"])

	var bare godo.HostedAgentTemplate
	require.NoError(t, json.Unmarshal([]byte(`{"template_id":"tpl-2","status":"TEMPLATE_STATUS_PENDING"}`), &bare))
	got = sessionArgValues(t, hostedAgentTemplateArgs, &bare)
	assert.Equal(t, "", got["baseTemplate"])
	assert.Equal(t, "", got["imageDigest"])
}

// Synthetic: a workspace before its first save, and one after; no live account was checked.
func TestHostedAgentWorkspaceArgs(t *testing.T) {
	var fresh godo.HostedAgentWorkspace
	require.NoError(t, json.Unmarshal([]byte(`{"workspace_id":"w-1","state":"AVAILABLE","size_limit_gib":10,"bytes_used":0,"created_by":"u-1","updated_by":"u-1"}`), &fresh))
	got := sessionArgValues(t, hostedAgentWorkspaceArgs, &fresh)
	assert.Equal(t, int64(10), got["sizeLimitGib"])
	assert.Nil(t, got["lastSavedAt"], "a workspace never saved has no save time")

	var saved godo.HostedAgentWorkspace
	require.NoError(t, json.Unmarshal([]byte(`{"workspace_id":"w-2","state":"ATTACHED","size_limit_gib":100,"bytes_used":5368709120,"last_saved_at":"2026-11-03T09:00:00Z","attached_session_id":"s-1"}`), &saved))
	got = sessionArgValues(t, hostedAgentWorkspaceArgs, &saved)
	assert.Equal(t, int64(5368709120), got["bytesUsed"])
	assert.Equal(t, "ATTACHED", got["state"])
	assert.Equal(t, time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC), *got["lastSavedAt"].(*time.Time))
}

// Synthetic: godo documents that a workspace page can be empty while a next token is set; the walk must not stop there.
func TestListHostedAgentWorkspacesFollowsTokenPastEmptyPage(t *testing.T) {
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v2/harness-runtime/workspaces", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("page_token") {
		case "":
			fmt.Fprint(w, `{"workspaces":[],"next_page_token":"p2"}`)
		default:
			fmt.Fprint(w, `{"workspaces":[{"workspace_id":"w-1"}],"next_page_token":""}`)
		}
	})
	got, err := listHostedAgentWorkspaces(context.Background(), client.HostedAgents)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "w-1", got[0].WorkspaceID)
}

// Synthetic: sessions, configs, workspaces, and triggers resolve one another from cached listings; a deleted target reads null.
func TestHostedAgentSessionCrossReferences(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/harness-runtime/sessions": {200, `{"sessions":[
			{"session_id":"s-0","name":"root","config_id":"cfg-1"},
			{"session_id":"s-1","name":"fork","config_id":"cfg-1","parent_session_id":"s-0","workspace_id":"w-1"},
			{"session_id":"s-2","name":"other","config_id":"cfg-2","parent_session_id":"s-gone"}
		]}`},
		"/v2/harness-runtime/configs":    {200, `{"configs":[{"id":"cfg-1","name":"reviewer"}]}`},
		"/v2/harness-runtime/workspaces": {200, `{"workspaces":[{"workspace_id":"w-1","attached_session_id":"s-1"}]}`},
	})
	root, err := CreateResource(rt, "digitalocean", map[string]*llx.RawData{})
	require.NoError(t, err)
	sessions, err := root.(*mqlDigitalocean).hostedAgentSessions()
	require.NoError(t, err)
	require.Len(t, sessions, 3)

	fork := sessions[1].(*mqlDigitaloceanHostedAgentSession)
	parent, err := fork.parentSession()
	require.NoError(t, err)
	assert.Equal(t, "root", parent.Name.Data)
	cfg, err := fork.config()
	require.NoError(t, err)
	assert.Equal(t, "reviewer", cfg.Name.Data)
	ws, err := fork.workspace()
	require.NoError(t, err)
	assert.Equal(t, "w-1", ws.Id.Data)

	orphan := sessions[2].(*mqlDigitaloceanHostedAgentSession)
	gone, err := orphan.parentSession()
	require.NoError(t, err)
	assert.Nil(t, gone)
	assert.True(t, orphan.ParentSession.IsNull())
	missingCfg, err := orphan.config()
	require.NoError(t, err)
	assert.Nil(t, missingCfg)

	rootSession := sessions[0].(*mqlDigitaloceanHostedAgentSession)
	noWs, err := rootSession.workspace()
	require.NoError(t, err)
	assert.Nil(t, noWs)
	assert.True(t, rootSession.Workspace.IsNull())

	attached, err := ws.attachedSession()
	require.NoError(t, err)
	assert.Equal(t, "fork", attached.Name.Data)

	started, err := cfg.sessions()
	require.NoError(t, err)
	assert.Len(t, started, 2, "only the sessions started from cfg-1")

	trigger := &mqlDigitaloceanHostedAgentTrigger{MqlRuntime: rt}
	trigger.cacheBoundSessionID = "s-0"
	bound, err := trigger.boundSession()
	require.NoError(t, err)
	assert.Equal(t, "root", bound.Name.Data)
}

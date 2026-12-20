// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from the listPolicies and getPolicy operations in
// https://github.com/docker/docs/blob/093ee5b6fdaa0b986c53d67fcd24ba254d6459cb/content/reference/api/ai-governance/api.yaml;
// no live organization with AI Governance was available.

func TestListGovernancePoliciesFollowsPageToken(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/v2/orgs/my-org/governance/policies", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer jwt", r.Header.Get("Authorization"))
		assert.Equal(t, "100", r.URL.Query().Get("page_size"))
		switch r.URL.Query().Get("page_token") {
		case "":
			fmt.Fprint(w, `{"data":[{"id":"pol_1","name":"Security Research","org":"my-org",
				"scope":{"teams":["d290f1ee-6c54-4b01-90e6-d701748f0851"]},
				"created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-23T00:00:00Z","type":"allowlist_v0"}],
				"next_page_token":"AQpte"}`)
		case "AQpte":
			fmt.Fprint(w, `{"data":[{"id":"pol_2","name":"MCP","org":"my-org","scope":{},
				"created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-22T00:00:00Z","type":"cedar_v1"}],
				"next_page_token":null}`)
		default:
			t.Errorf("unexpected page token %q", r.URL.Query().Get("page_token"))
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	policies, err := newTestConn(srv).ListGovernancePolicies(context.Background(), "my-org")
	require.NoError(t, err)
	require.Len(t, policies, 2)
	assert.Equal(t, "pol_1", policies[0].ID)
	assert.Equal(t, "Security Research", policies[0].Name)
	assert.Equal(t, []string{"d290f1ee-6c54-4b01-90e6-d701748f0851"}, policies[0].Scope.Teams)
	assert.Equal(t, "allowlist_v0", policies[0].Type)
	require.NotNil(t, policies[0].UpdatedAt.T)
	assert.Equal(t, 23, policies[0].UpdatedAt.T.Day())
	assert.Equal(t, "cedar_v1", policies[1].Type)
	assert.Empty(t, policies[1].Scope.Teams, "an empty scope applies org-wide")
}

func TestListGovernancePoliciesStopsOnRepeatedToken(t *testing.T) {
	var authCalls, pages int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/v2/orgs/my-org/governance/policies", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&pages, 1)
		fmt.Fprint(w, `{"data":[{"id":"pol_1","name":"a","org":"my-org","type":"allowlist_v0"}],"next_page_token":"same"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	policies, err := newTestConn(srv).ListGovernancePolicies(context.Background(), "my-org")
	require.NoError(t, err)
	assert.Len(t, policies, 2)
	assert.Equal(t, int32(2), atomic.LoadInt32(&pages), "a cursor seen before ends the walk")
}

func TestGetGovernancePolicyDecodesRules(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/v2/orgs/my-org/governance/policies/pol_net", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"pol_net","name":"net","org":"my-org","scope":{},
			"created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-22T00:00:00Z",
			"allowlist_v0":{"domain":"network","rules":[
				{"id":"rule_1","name":"github","actions":["connect:tcp"],"resources":["**.github.com:443"],"decision":"allow"},
				{"id":"rule_2","name":"no uploads","actions":["request:post"],"http_resources":[
					{"host":"*.example.com","port":443,"path":"/upload/**","query":{"parameters":[{"name":"token","value_pattern":"*"}]}},
					{"host":"api.example.com","path":"/**"}],"decision":"deny"}]}}`)
	})
	mux.HandleFunc("/v2/orgs/my-org/governance/policies/pol_mcp", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"pol_mcp","name":"mcp","org":"my-org","scope":{"teams":["t1"]},
			"created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-22T00:00:00Z",
			"cedar_v1":{"text":"permit(principal, action == MCP::Action::\"call_tool\", resource is MCP::Tool);",
			"schema_url":"https://schemas.docker.com/policy/cedar/v1/mcp/v0"}}`)
	})
	mux.HandleFunc("/v2/orgs/my-org/governance/policies/pol_empty", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"pol_empty","name":"empty","org":"my-org","scope":{},
			"created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-22T00:00:00Z"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := newTestConn(srv)

	net, err := c.GetGovernancePolicy(context.Background(), "my-org", "pol_net")
	require.NoError(t, err)
	require.NotNil(t, net.AllowlistV0)
	assert.Nil(t, net.CedarV1)
	assert.Equal(t, "network", net.AllowlistV0.Domain)
	require.Len(t, net.AllowlistV0.Rules, 2)
	allow := net.AllowlistV0.Rules[0]
	assert.Equal(t, []string{"connect:tcp"}, allow.Actions)
	assert.Equal(t, []string{"**.github.com:443"}, allow.Resources)
	assert.Equal(t, "allow", allow.Decision)
	deny := net.AllowlistV0.Rules[1]
	assert.Empty(t, deny.Resources)
	require.Len(t, deny.HTTPResources, 2)
	require.NotNil(t, deny.HTTPResources[0].Port)
	assert.Equal(t, int64(443), *deny.HTTPResources[0].Port)
	assert.Equal(t, "/upload/**", deny.HTTPResources[0].Path)
	require.NotNil(t, deny.HTTPResources[0].Query)
	assert.Equal(t, "*", deny.HTTPResources[0].Query.Parameters[0].ValuePattern)
	assert.Nil(t, deny.HTTPResources[1].Port, "an absent port means every port")
	assert.Nil(t, deny.HTTPResources[1].Query)

	mcp, err := c.GetGovernancePolicy(context.Background(), "my-org", "pol_mcp")
	require.NoError(t, err)
	assert.Nil(t, mcp.AllowlistV0)
	require.NotNil(t, mcp.CedarV1)
	assert.Equal(t, "https://schemas.docker.com/policy/cedar/v1/mcp/v0", mcp.CedarV1.SchemaURL)
	assert.Contains(t, mcp.CedarV1.Text, "MCP::Tool")

	empty, err := c.GetGovernancePolicy(context.Background(), "my-org", "pol_empty")
	require.NoError(t, err)
	assert.Nil(t, empty.AllowlistV0, "allowlist_v0 is omitted while the policy has no rules")
	assert.Nil(t, empty.CedarV1)
}

func TestGovernancePermissionDenied(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/v2/orgs/my-org/governance/policies", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":"permission_denied","message":"the org is not entitled to use governance"}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, err := newTestConn(srv).ListGovernancePolicies(context.Background(), "my-org")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not entitled to use governance")
	assert.True(t, errors.Is(Classify(err), llx.ErrForbidden))
}

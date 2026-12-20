// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the listSandboxes, getNetworkPolicy and listPolicies
// operations in
// https://github.com/docker/docs/blob/093ee5b6fdaa0b986c53d67fcd24ba254d6459cb/content/reference/api/sandboxes/openapi.yaml;
// no account with Cloud Sandboxes access was available.

// newSandboxesTestConn serves the token exchange from hub and the Sandboxes
// API from sbx, so a test sees which host each request goes to.
func newSandboxesTestConn(t *testing.T, sbx http.Handler) *DockercloudConnection {
	var authCalls int32
	hubMux := http.NewServeMux()
	hubMux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	hub := httptest.NewServer(hubMux)
	t.Cleanup(hub.Close)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer jwt", r.Header.Get("Authorization"), "the Hub bearer token is sent to the Sandboxes API")
		sbx.ServeHTTP(w, r)
	}))
	t.Cleanup(api.Close)
	c := newTestConn(hub)
	c.sandboxesBaseURL = api.URL
	return c
}

func TestListSandboxesFollowsCursor(t *testing.T) {
	var pages int32
	c := newSandboxesTestConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v0/sandboxes", r.URL.Path)
		atomic.AddInt32(&pages, 1)
		assert.Equal(t, "100", r.URL.Query().Get("limit"))
		switch r.URL.Query().Get("page_cursor") {
		case "":
			fmt.Fprint(w, `{"sandboxes":[{"id":"sb-1","display_name":"claude","status":"running",
				"image_ref":"oci://docker.io/docker/sandbox-templates:claude-code",
				"kits":[{"ref":"oci://docker.io/docker/claude-code:1","digest":"sha256:abc","kind":"workload","name":"claude-code","args":{"api_key":"not-decoded"}}],
				"bindings":{"credentials":[{"service":"anthropic","secret_id":"sec-1","outcome":"bound","declared_by":"oci://docker.io/docker/claude-code:1"}],
				"volumes":[{"path":"/workspace","outcome":"ephemeral","declared_by":"oci://docker.io/docker/claude-code:1"}]},
				"created_at":"2026-12-01T10:00:00Z","on_timeout":"stop"}],
				"next_page_cursor":"c2","total_count":2,"_info":"x"}`)
		case "c2":
			fmt.Fprint(w, `{"sandboxes":[{"id":"sb-2","status":"stopped"}],"total_count":2,"_info":"x"}`)
		default:
			t.Errorf("unexpected cursor %q", r.URL.Query().Get("page_cursor"))
		}
	}))

	sbs, err := c.ListSandboxes(context.Background())
	require.NoError(t, err)
	require.Len(t, sbs, 2)
	assert.Equal(t, int32(2), atomic.LoadInt32(&pages))

	sb := sbs[0]
	assert.Equal(t, "claude", sb.DisplayName)
	assert.Equal(t, "running", sb.Status)
	assert.Equal(t, "oci://docker.io/docker/sandbox-templates:claude-code", sb.ImageRef)
	assert.Equal(t, "stop", sb.OnTimeout)
	require.NotNil(t, sb.CreatedAt.T)
	require.Len(t, sb.Kits, 1)
	assert.Equal(t, SandboxKit{Ref: "oci://docker.io/docker/claude-code:1", Digest: "sha256:abc", Kind: "workload", Name: "claude-code"}, sb.Kits[0])
	require.NotNil(t, sb.Bindings)
	assert.Equal(t, "sec-1", sb.Bindings.Credentials[0].SecretID)
	assert.Equal(t, "bound", sb.Bindings.Credentials[0].Outcome)
	assert.Equal(t, "/workspace", sb.Bindings.Volumes[0].Path)
	assert.Equal(t, "ephemeral", sb.Bindings.Volumes[0].Outcome)

	assert.Nil(t, sbs[1].Bindings, "bindings are omitted for a sandbox without a kit lock")
	assert.Nil(t, sbs[1].CreatedAt.T)
}

func TestGetSandboxNetworkPolicy(t *testing.T) {
	c := newSandboxesTestConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v0/sandboxes/sb-1/network-policy", r.URL.Path)
		fmt.Fprint(w, `{"etag":"\"1\"","effective":{"mode":"deny_all",
			"allow_networks":[{"network":"api.anthropic.com","layer":"kit"},{"network":"**.github.com","layer":"org"}],
			"deny_networks":[{"network":"10.0.0.0/8","layer":"default"}]},
			"exact":{"revision":"1","nodes":[]},"_info":"x"}`)
	}))

	np, err := c.GetSandboxNetworkPolicy(context.Background(), "sb-1")
	require.NoError(t, err)
	assert.Equal(t, "deny_all", np.Effective.Mode)
	assert.Equal(t, []NetworkPolicyRule{{Network: "api.anthropic.com", Layer: "kit"}, {Network: "**.github.com", Layer: "org"}}, np.Effective.AllowNetworks)
	assert.Equal(t, []NetworkPolicyRule{{Network: "10.0.0.0/8", Layer: "default"}}, np.Effective.DenyNetworks)
}

func TestListPersonalPolicies(t *testing.T) {
	c := newSandboxesTestConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v0/policies", r.URL.Path)
		assert.Empty(t, r.URL.RawQuery, "the policy list refuses paging parameters")
		fmt.Fprint(w, `{"policies":[{"id":"p1","etag":"\"1\"","display_name":"open","applies_to":"all_sandboxes",
			"enabled":true,"managed_by":"owner","built_in":false,"approval":"none",
			"rules":[{"id":"r1","display_name":"all","decision":"allow","actions":["connect_tcp"],"targets":["**"],"excluded_targets":["169.254.169.254"]},
			{"id":"r2","decision":"deny","actions":["http_post"],"http_targets":[{"host":"*.example.com","port":443,"path":"/**","query_parameters":[{"name":"q","value_pattern":"*"}]}]}],
			"created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T10:00:00Z"}],"total_count":1,"_info":"x"}`)
	}))

	ps, err := c.ListPersonalPolicies(context.Background())
	require.NoError(t, err)
	require.Len(t, ps, 1)
	p := ps[0]
	assert.Equal(t, "open", p.DisplayName)
	assert.Equal(t, "all_sandboxes", p.AppliesTo)
	assert.True(t, p.Enabled)
	assert.False(t, p.BuiltIn)
	assert.Equal(t, "owner", p.ManagedBy)
	assert.Equal(t, "none", p.Approval)
	require.Len(t, p.Rules, 2)
	assert.Equal(t, []string{"**"}, p.Rules[0].Targets)
	assert.Equal(t, []string{"169.254.169.254"}, p.Rules[0].ExcludedTargets)
	assert.Equal(t, "", p.Rules[1].DisplayName)
	require.NotNil(t, p.Rules[1].HTTPTargets[0].Port)
	assert.Equal(t, int64(443), *p.Rules[1].HTTPTargets[0].Port)
	assert.Equal(t, "q", p.Rules[1].HTTPTargets[0].QueryParameters[0].Name)
}

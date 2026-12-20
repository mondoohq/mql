// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func sandboxesRoot(t *testing.T, runtime *plugin.Runtime) *mqlDockercloudSandboxes {
	res, err := CreateResource(runtime, "dockercloud.sandboxes", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlDockercloudSandboxes)
}

// governanceRoutes are AI Governance and team endpoints.
// Synthetic: from the listPolicies and getPolicy operations in
// https://github.com/docker/docs/blob/093ee5b6fdaa0b986c53d67fcd24ba254d6459cb/content/reference/api/ai-governance/api.yaml
// and https://docs.docker.com/reference/api/hub/latest/#tag/groups/operation/getV2OrgsByOrgNameGroups;
// no organization with AI Governance was available.
var governanceRoutes = map[string]string{
	"/v2/orgs/docker/groups": `{"count":2,"next":null,"results":[
		{"id":10,"uuid":"D290F1EE-6C54-4B01-90E6-D701748F0851","name":"research","description":"","member_count":1,"role":"member"},
		{"id":11,"uuid":"u11","name":"dev","description":"","member_count":2,"role":"member"}]}`,
	"/v2/orgs/docker/governance/policies": `{"data":[
		{"id":"pol_net","name":"network","org":"docker","scope":{"teams":["d290f1ee-6c54-4b01-90e6-d701748f0851","deleted-team"]},
		 "created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-23T00:00:00Z","type":"allowlist_v0"},
		{"id":"pol_fs","name":"mounts","org":"docker","scope":{},
		 "created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-22T00:00:00Z","type":"allowlist_v0"},
		{"id":"pol_mcp","name":"mcp","org":"docker","scope":{"teams":[]},
		 "created_at":"2026-04-22T00:00:00Z","updated_at":"2026-04-22T00:00:00Z","type":"cedar_v1"}],
		"next_page_token":null}`,
	"/v2/orgs/docker/governance/policies/pol_net": `{"id":"pol_net","name":"network","org":"docker","scope":{},
		"allowlist_v0":{"domain":"network","rules":[
		{"id":"rule_1","name":"github","actions":["connect:tcp"],"resources":["**.github.com:443"],"decision":"allow"},
		{"id":"rule_2","name":"no uploads","actions":["request:post"],"http_resources":[
			{"host":"*.example.com","path":"/upload/**","query":{"parameters":[{"name":"token","value_pattern":"*"}]}}],"decision":"deny"}]}}`,
	"/v2/orgs/docker/governance/policies/pol_fs": `{"id":"pol_fs","name":"mounts","org":"docker","scope":{},
		"allowlist_v0":{"domain":"filesystem","rules":[
		{"id":"rule_1","name":"home","actions":["read","write"],"resources":["/Users/*/src/**"],"decision":"allow"}]}}`,
	"/v2/orgs/docker/governance/policies/pol_mcp": `{"id":"pol_mcp","name":"mcp","org":"docker","scope":{},
		"cedar_v1":{"text":"permit(principal, action, resource);","schema_url":"https://schemas.docker.com/policy/cedar/v1/mcp/v0"}}`,
}

func TestOrganizationPoliciesNeedAnOrganization(t *testing.T) {
	runtime := newFakeRuntime(t, "", governanceRoutes)
	policies := sandboxesRoot(t, runtime).GetOrganizationPolicies()
	require.Error(t, policies.Error)
	assert.True(t, errors.Is(policies.Error, llx.ErrNotApplicable))
}

func TestOrganizationPoliciesRefused(t *testing.T) {
	runtime := newFakeRuntime(t, "docker", map[string]string{"/v2/orgs/docker/governance/policies": "403"})
	policies := sandboxesRoot(t, runtime).GetOrganizationPolicies()
	require.Error(t, policies.Error)
	assert.True(t, errors.Is(policies.Error, llx.ErrForbidden))
}

func TestOrganizationPolicies(t *testing.T) {
	runtime := newFakeRuntime(t, "docker", governanceRoutes)
	policies := sandboxesRoot(t, runtime).GetOrganizationPolicies()
	require.NoError(t, policies.Error)
	require.Len(t, policies.Data, 3)
	net := policies.Data[0].(*mqlDockercloudSandboxesOrganizationPolicy)
	fs := policies.Data[1].(*mqlDockercloudSandboxesOrganizationPolicy)
	mcp := policies.Data[2].(*mqlDockercloudSandboxesOrganizationPolicy)

	assert.Equal(t, "allowlist_v0", net.Type.Data)
	assert.False(t, net.OrgWide.Data)
	assert.True(t, fs.OrgWide.Data, "an empty scope applies org-wide")
	assert.True(t, mcp.OrgWide.Data, "an empty team list applies org-wide")
	require.NotNil(t, net.UpdatedAt.Data)
	assert.Equal(t, 23, net.UpdatedAt.Data.Day())

	// The scope's team id matches the team UUID case-insensitively; a team
	// the organization no longer lists is dropped.
	teams := net.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	assert.Equal(t, "research", teams.Data[0].(*mqlDockercloudHubOrganizationTeam).Name.Data)
	assert.Empty(t, fs.GetTeams().Data)

	domain := net.GetDomain()
	require.NoError(t, domain.Error)
	assert.Equal(t, "network", domain.Data)
	assert.True(t, net.GetCedarPolicy().IsNull(), "an allowlist policy has no Cedar text")

	rules := net.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 2)
	allow := rules.Data[0].(*mqlDockercloudSandboxesOrganizationPolicyRule)
	assert.Equal(t, "allow", allow.Decision.Data)
	assert.Equal(t, []any{"connect:tcp"}, allow.Actions.Data)
	assert.Equal(t, []any{"**.github.com:443"}, allow.Resources.Data)
	assert.Empty(t, allow.HttpResources.Data)
	deny := rules.Data[1].(*mqlDockercloudSandboxesOrganizationPolicyRule)
	assert.Empty(t, deny.Resources.Data)
	require.Len(t, deny.HttpResources.Data, 1)
	target := deny.HttpResources.Data[0].(map[string]any)
	assert.Equal(t, "*.example.com", target["host"])
	assert.Nil(t, target["port"], "an absent port means every port")
	assert.Equal(t, []any{map[string]any{"name": "token", "valuePattern": "*"}}, target["queryParameters"])

	// Rule ids repeat across policies; each rule keeps its own values.
	fsRules := fs.GetRules()
	require.NoError(t, fsRules.Error)
	require.Len(t, fsRules.Data, 1)
	home := fsRules.Data[0].(*mqlDockercloudSandboxesOrganizationPolicyRule)
	assert.Equal(t, "rule_1", home.Id.Data)
	assert.Equal(t, []any{"/Users/*/src/**"}, home.Resources.Data)
	assert.Equal(t, "github", allow.Name.Data)

	assert.True(t, mcp.GetDomain().IsNull(), "a Cedar policy has no allowlist domain")
	assert.Empty(t, mcp.GetRules().Data)
	assert.Equal(t, "permit(principal, action, resource);", mcp.GetCedarPolicy().Data)
	assert.Equal(t, "https://schemas.docker.com/policy/cedar/v1/mcp/v0", mcp.GetCedarSchemaUrl().Data)
}

// sandboxRoutes are Docker Sandboxes endpoints.
// Synthetic: from the listSandboxes, getNetworkPolicy and listPolicies
// operations in
// https://github.com/docker/docs/blob/093ee5b6fdaa0b986c53d67fcd24ba254d6459cb/content/reference/api/sandboxes/openapi.yaml;
// no account with Cloud Sandboxes access was available.
var sandboxRoutes = map[string]string{
	"/v0/sandboxes": `{"sandboxes":[
		{"id":"sb-1","display_name":"claude","status":"running","image_ref":"oci://docker.io/docker/sandbox:1",
		 "kits":[{"ref":"oci://docker.io/docker/claude-code:1","digest":"sha256:abc","kind":"workload","name":"claude-code","args":{"key":"value"}}],
		 "bindings":{"credentials":[{"service":"anthropic","secret_id":"sec-1","outcome":"bound","declared_by":"oci://docker.io/docker/claude-code:1"}],
		 "volumes":[{"path":"/workspace","outcome":"ephemeral","declared_by":"oci://docker.io/docker/claude-code:1"}]},
		 "created_at":"2026-12-01T10:00:00Z","on_timeout":"stop"},
		{"id":"sb-2","status":"stopped"}],"total_count":2,"_info":"x"}`,
	"/v0/sandboxes/sb-1/network-policy": `{"effective":{"mode":"deny_all",
		"allow_networks":[{"network":"**.github.com","layer":"org"}],
		"deny_networks":[{"network":"10.0.0.0/8","layer":"default"}]},"exact":{},"_info":"x"}`,
	"/v0/sandboxes/sb-2/network-policy": `{"effective":{"mode":"","allow_networks":[],"deny_networks":[]},"exact":{},"_info":"x"}`,
	"/v0/policies": `{"policies":[{"id":"p1","etag":"1","display_name":"open","applies_to":"all_sandboxes",
		"enabled":true,"managed_by":"owner","built_in":false,"approval":"none",
		"rules":[{"id":"r1","display_name":"all","decision":"allow","actions":["connect_tcp"],"targets":["**"]},
		{"id":"r2","decision":"deny","actions":["http_post"],"http_targets":[{"host":"*.example.com","port":443}]}],
		"created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T10:00:00Z"}],"total_count":1,"_info":"x"}`,
}

func TestSandboxes(t *testing.T) {
	runtime := newFakeRuntime(t, "", sandboxRoutes)
	sbs := sandboxesRoot(t, runtime).GetSandboxes()
	require.NoError(t, sbs.Error)
	require.Len(t, sbs.Data, 2)
	sb := sbs.Data[0].(*mqlDockercloudSandboxesSandbox)
	assert.Equal(t, "claude", sb.DisplayName.Data)
	assert.Equal(t, "running", sb.Status.Data)
	assert.Equal(t, "stop", sb.OnTimeout.Data)
	assert.Equal(t, []any{map[string]any{"ref": "oci://docker.io/docker/claude-code:1", "digest": "sha256:abc", "kind": "workload", "name": "claude-code"}},
		sb.Kits.Data, "kit arguments are never exposed")
	assert.Equal(t, []any{map[string]any{"service": "anthropic", "secretId": "sec-1", "outcome": "bound", "declaredBy": "oci://docker.io/docker/claude-code:1"}}, sb.CredentialBindings.Data)
	assert.Equal(t, "ephemeral", sb.VolumeBindings.Data[0].(map[string]any)["outcome"])

	assert.Equal(t, "deny_all", sb.GetNetworkPolicyMode().Data)
	assert.Equal(t, []any{map[string]any{"network": "**.github.com", "layer": "org"}}, sb.GetAllowedNetworks().Data)
	assert.Equal(t, []any{map[string]any{"network": "10.0.0.0/8", "layer": "default"}}, sb.GetDeniedNetworks().Data)

	bare := sbs.Data[1].(*mqlDockercloudSandboxesSandbox)
	assert.Nil(t, bare.CreatedAt.Data)
	assert.Empty(t, bare.CredentialBindings.Data)
	assert.True(t, bare.GetNetworkPolicyMode().IsNull(), "no effective policy reported")
}

func TestSandboxesRefused(t *testing.T) {
	runtime := newFakeRuntime(t, "", map[string]string{"/v0/sandboxes": "403"})
	sbs := sandboxesRoot(t, runtime).GetSandboxes()
	require.Error(t, sbs.Error)
	assert.True(t, errors.Is(sbs.Error, llx.ErrForbidden))
}

func TestPersonalPolicies(t *testing.T) {
	runtime := newFakeRuntime(t, "", sandboxRoutes)
	ps := sandboxesRoot(t, runtime).GetPersonalPolicies()
	require.NoError(t, ps.Error)
	require.Len(t, ps.Data, 1)
	p := ps.Data[0].(*mqlDockercloudSandboxesPersonalPolicy)
	assert.Equal(t, "open", p.Name.Data)
	assert.Equal(t, "all_sandboxes", p.AppliesTo.Data)
	assert.True(t, p.Enabled.Data)
	assert.False(t, p.BuiltIn.Data)

	rules := p.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 2)
	all := rules.Data[0].(*mqlDockercloudSandboxesPersonalPolicyRule)
	assert.Equal(t, []any{"**"}, all.Targets.Data)
	assert.Empty(t, all.ExcludedTargets.Data)
	post := rules.Data[1].(*mqlDockercloudSandboxesPersonalPolicyRule)
	assert.Equal(t, "", post.Name.Data)
	assert.Equal(t, int64(443), post.HttpTargets.Data[0].(map[string]any)["port"])
}

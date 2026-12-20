// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: CredentialWithoutValue from
// https://docs.envzero.com/api-reference/configuration/list-organization-credentials.md
const credentialsFixture = `[
  {"id": "cred-1", "name": "prod-oidc", "type": "AWS_OIDC", "value": null, "organizationId": "org-1",
   "projectId": "p-parent", "projectIds": ["p-parent", "p-child"], "awsAccountId": "123456789012",
   "updatedAt": "2026-10-10T10:10:10.000Z", "createdByUser": {"user_id": "auth0|alice"}},
  {"id": "cred-2", "name": "legacy keys", "type": "AWS_ACCESS_KEYS_FOR_DEPLOYMENT", "value": null, "organizationId": "org-1",
   "projectIds": [], "createdByUser": {"user_id": "apikey|ci"}}
]`

func settingsRoutes() map[string]string {
	routes := environmentRoutes()
	routes["GET /credentials"] = credentialsFixture
	return routes
}

func testOrganization(t *testing.T, routes map[string]string) *mqlEnv0Organization {
	t.Helper()
	runtime, _ := newTestRuntime(t, routes)
	org, err := (&mqlEnv0{MqlRuntime: runtime}).organization()
	require.NoError(t, err)
	return org
}

func TestCredentialsDecode(t *testing.T) {
	org := testOrganization(t, settingsRoutes())
	creds, err := org.credentials()
	require.NoError(t, err)
	require.Len(t, creds, 2)

	oidc := creds[0].(*mqlEnv0Credential)
	assert.Equal(t, "AWS_OIDC", oidc.Type.Data)
	assert.Equal(t, "123456789012", oidc.AwsAccountId.Data)
	projects, err := oidc.projects()
	require.NoError(t, err)
	assert.Len(t, projects, 2)
	home, err := oidc.ownerProject()
	require.NoError(t, err)
	assert.Equal(t, "p-parent", home.Id.Data)
	by, err := oidc.createdBy()
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", by.Email.Data)

	legacy := creds[1].(*mqlEnv0Credential)
	assert.True(t, legacy.AwsAccountId.IsNull())
	home, err = legacy.ownerProject()
	require.NoError(t, err)
	assert.Nil(t, home, "an organization-level credential has no project")
	by, err = legacy.createdBy()
	require.NoError(t, err)
	assert.Nil(t, by, "a creator who is not an organization member reads null")
	assert.True(t, legacy.CreatedBy.IsNull())
}

// Synthetic: CredentialsApi.ApiKey from
// https://docs.envzero.com/api-reference/credentials/list-organization-api-keys.md
// The secret is invented; the test proves it is never decoded.
func TestAPIKeysDecodeWithoutSecret(t *testing.T) {
	const body = `[
	  {"id": "ak-1", "name": "ci", "apiKeyId": "abcd1234", "apiKeySecret": "MARKER-APIKEY-VALUE",
	   "organizationRole": "Admin", "readOnly": false, "isBlocked": false, "exceedsMaxLifetime": true,
	   "createdBy": "auth0|alice", "createdAt": "2024-02-02T00:00:00.000Z", "lastUsedAt": "2026-12-17T23:00:00.000Z",
	   "ipAllowlist": [{"type": "range", "start": "198.51.100.1", "end": "198.51.100.20"}]},
	  {"id": "ak-2", "name": "unused", "apiKeyId": "efgh5678", "organizationRole": "User", "readOnly": true,
	   "createdBy": "auth0|gone", "createdAt": "2023-01-01T00:00:00.000Z", "lastUsedAt": null, "expiresAt": "2027-01-01T00:00:00.000Z"}
	]`
	routes := settingsRoutes()
	routes["GET /api-keys"] = body
	org := testOrganization(t, routes)

	keys, err := org.apiKeys()
	require.NoError(t, err)
	require.Len(t, keys, 2)
	ci := keys[0].(*mqlEnv0ApiKey)
	assert.Equal(t, "Admin", ci.OrganizationRole.Data)
	assert.Equal(t, "abcd1234", ci.KeyId.Data)
	assert.True(t, ci.ExceedsMaxLifetime.Data)
	assert.True(t, ci.ExpiresAt.IsNull(), "a key that never expires reads null")
	require.Len(t, ci.IpAllowlist.Data, 1)
	assert.Equal(t, "range", ci.IpAllowlist.Data[0].(map[string]any)["type"])
	by, err := ci.createdBy()
	require.NoError(t, err)
	assert.Equal(t, "auth0|alice", by.Id.Data)

	unused := keys[1].(*mqlEnv0ApiKey)
	assert.True(t, unused.LastUsedAt.IsNull(), "a key never used reads null")
	assert.True(t, unused.ReadOnly.Data)
	assert.Equal(t, 2027, unused.ExpiresAt.Data.Year())

	var recs []apiKeyRecord
	require.NoError(t, json.Unmarshal([]byte(body), &recs))
	b, err := json.Marshal(recs)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "MARKER-APIKEY", "the record type has no field the secret can land in")
}

// Synthetic: an API key holding a custom organization role by ID; no target
// showed this.
func TestAPIKeyCustomRole(t *testing.T) {
	routes := settingsRoutes()
	routes["GET /roles"] = rolesFixture
	routes["GET /api-keys"] = `[
	  {"id": "ak-1", "name": "ci", "apiKeyId": "abcd1234", "organizationRole": "Admin"},
	  {"id": "ak-3", "name": "ops", "apiKeyId": "ijkl9012", "organizationRole": "role-ops"}
	]`
	org := testOrganization(t, routes)
	keys, err := org.apiKeys()
	require.NoError(t, err)
	require.Len(t, keys, 2)

	admin := keys[0].(*mqlEnv0ApiKey)
	role, err := admin.customRole()
	require.NoError(t, err)
	assert.Nil(t, role)
	assert.True(t, admin.CustomRole.IsNull(), "a built-in role resolves to null")

	ops := keys[1].(*mqlEnv0ApiKey)
	role, err = ops.customRole()
	require.NoError(t, err)
	require.NotNil(t, role)
	assert.Equal(t, "Operators", role.Name.Data)
}

// Synthetic: NotificationsApi.NotificationEndpointWithoutSecret from
// https://docs.envzero.com/api-reference/notifications/list-notification-endpoints.md
// and ConfigurationApi.SshKey from
// https://docs.envzero.com/api-reference/configuration/list-all-available-ssh-keys.md
func TestNotificationsAndSshKeysDropDestinationsAndKeyMaterial(t *testing.T) {
	const notifications = `[{"id": "ne-1", "name": "ops", "type": "Slack", "value": "https://example.invalid/hook/MARKER-HOOK-PATH", "createdBy": "auth0|alice"}]`
	const sshKeys = `[{"id": "ssh-1", "name": "modules", "value": "MARKER-SSH-KEY-MATERIAL", "userId": "auth0|alice"}]`
	var n []notificationRecord
	require.NoError(t, json.Unmarshal([]byte(notifications), &n))
	b, _ := json.Marshal(n)
	assert.NotContains(t, string(b), "MARKER-HOOK-PATH")
	assert.Equal(t, "Slack", n[0].Type)

	var k []sshKeyRecord
	require.NoError(t, json.Unmarshal([]byte(sshKeys), &k))
	b, _ = json.Marshal(k)
	assert.NotContains(t, string(b), "MARKER-SSH-KEY-MATERIAL")
	assert.Equal(t, "auth0|alice", k[0].UserID)

	routes := settingsRoutes()
	routes["GET /notifications/endpoints"] = notifications
	org := testOrganization(t, routes)
	list, err := org.notifications()
	require.NoError(t, err)
	require.Len(t, list, 1)
	by, err := list[0].(*mqlEnv0Notification).createdBy()
	require.NoError(t, err)
	assert.Equal(t, "Alice A", by.Name.Data)
}

// Synthetic: BlueprintApi.FindAllApprovalPolicies.Response from
// https://docs.envzero.com/api-reference/approval-policy/list-approval-policies.md
func TestApprovalPolicies(t *testing.T) {
	routes := settingsRoutes()
	routes["GET /approval-policies"] = `[
	  {"policy": {"id": "ap-1", "name": "prod approvals", "type": "approval-policy", "repository": "https://github.com/acme/policies",
	              "revision": "main", "path": "approvals/prod", "isGitLab": false, "vcsConnectionId": "vcs-1"},
	   "assignments": [
	     {"scope": "PROJECT", "scopeId": "p-parent", "blueprintId": "ap-1", "scopeName": "Production"},
	     {"scope": "BLUEPRINT", "scopeId": "tpl-1", "blueprintId": "ap-1", "scopeName": "vpc"}
	   ]},
	  {"policy": {"id": "ap-2", "name": "unused", "repository": "https://github.com/acme/policies"}, "assignments": []}
	]`
	org := testOrganization(t, routes)

	list, err := org.approvalPolicies()
	require.NoError(t, err)
	require.Len(t, list, 2)
	prod := list[0].(*mqlEnv0ApprovalPolicy)
	assert.Equal(t, "approvals/prod", prod.Path.Data)
	require.Len(t, prod.Assignments.Data, 2)
	assert.Equal(t, "BLUEPRINT", prod.Assignments.Data[1].(map[string]any)["scope"])
	projects, err := prod.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	assert.Equal(t, "p-parent", projects[0].(*mqlEnv0Project).Id.Data)
	vcs, err := prod.vcsConnection()
	require.NoError(t, err)
	assert.Equal(t, "vcs-1", vcs.Id.Data)

	unused := list[1].(*mqlEnv0ApprovalPolicy)
	assert.Equal(t, []any{}, unused.Assignments.Data)
	assert.True(t, unused.Revision.IsNull())

	parent := testProject(t, routes, "p-parent")
	got, err := parent.approvalPolicies()
	require.NoError(t, err)
	require.Len(t, got, 1)
	child := testProject(t, routes, "p-child")
	got, err = child.approvalPolicies()
	require.NoError(t, err)
	assert.Empty(t, got, "a policy on the parent project is not listed as assigned to the child")
}

// Synthetic: BlueprintApi.GetCustomFlowAssignments.Response from
// https://docs.envzero.com/api-reference/custom-flow/get-custom-flow-assignments.md
func TestCustomFlows(t *testing.T) {
	routes := settingsRoutes()
	routes["POST /custom-flow/get-assignments"] = `[
	  {"scope": "ORGANIZATION", "scopeId": "org-1", "blueprintId": "cf-1", "order": 0,
	   "customFlowTemplate": {"id": "cf-1", "name": "checkov", "repository": "https://github.com/acme/flows", "path": "checkov.yml",
	                          "sshKeys": [{"id": "ssh-1", "name": "modules"}]}},
	  {"scope": "PROJECT", "scopeId": "p-child", "blueprintId": "cf-1", "order": 1,
	   "customFlowTemplate": {"id": "cf-1", "name": "checkov", "repository": "https://github.com/acme/flows", "path": "checkov.yml"}},
	  {"scope": "PROJECT", "scopeId": "p-child", "blueprintId": "cf-2", "order": 0,
	   "customFlowTemplate": {"id": "cf-2", "name": "infracost", "repository": "https://github.com/acme/flows", "isAzureDevOps": true}},
	  {"scope": "BLUEPRINT", "scopeId": "tpl-1", "blueprintId": "cf-2", "order": 0,
	   "customFlowTemplate": {"id": "cf-2", "name": "infracost", "repository": "https://github.com/acme/flows", "isAzureDevOps": true}}
	]`
	runtime, fs := newTestRuntime(t, routes)
	org, err := (&mqlEnv0{MqlRuntime: runtime}).organization()
	require.NoError(t, err)

	flows, err := org.customFlows()
	require.NoError(t, err)
	require.Len(t, flows, 2, "assignments of one flow are grouped")
	checkov := flows[0].(*mqlEnv0CustomFlow)
	assert.Equal(t, "checkov", checkov.Name.Data)
	assert.Len(t, checkov.Assignments.Data, 2)
	projects, err := checkov.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	keys, err := checkov.sshKeys()
	require.NoError(t, err)
	assert.Len(t, keys, 1)
	tpls, err := checkov.templates()
	require.NoError(t, err)
	assert.Empty(t, tpls)
	infracost := flows[1].(*mqlEnv0CustomFlow)
	assert.Equal(t, "azureDevops", infracost.VcsProvider.Data)
	tpls, err = infracost.templates()
	require.NoError(t, err)
	require.Len(t, tpls, 1, "a template-scope assignment resolves to the template")
	assert.Equal(t, "tpl-1", tpls[0].(*mqlEnv0Template).Id.Data)

	// one POST covers the organization, every project, and every template
	var body []customFlowScopeRequest
	require.NoError(t, json.Unmarshal([]byte(fs.postBody["POST /custom-flow/get-assignments"]), &body))
	assert.Equal(t, []customFlowScopeRequest{
		{Scope: "ORGANIZATION", ScopeID: "org-1"},
		{Scope: "PROJECT", ScopeID: "p-parent"},
		{Scope: "PROJECT", ScopeID: "p-child"},
		{Scope: "BLUEPRINT", ScopeID: "tpl-1"},
		{Scope: "BLUEPRINT", ScopeID: "tpl-2"},
	}, body)

	child := testProject(t, routes, "p-child")
	got, err := child.customFlows()
	require.NoError(t, err)
	assert.Len(t, got, 2)
	parent := testProject(t, routes, "p-parent")
	got, err = parent.customFlows()
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestGroupCustomFlowsSkipsRecordsWithoutID(t *testing.T) {
	out := groupCustomFlows([]customFlowAssignmentRecord{
		{customFlowAssignment: customFlowAssignment{Scope: "PROJECT", ScopeID: "p1"}},
		{customFlowAssignment: customFlowAssignment{Scope: "PROJECT", ScopeID: "p1"}, CustomFlowTemplate: repoTemplateRecord{ID: "cf-9"}},
	})
	require.Len(t, out, 1)
	assert.Equal(t, "cf-9", out[0].Flow.ID)
}

// Synthetic: AgentSettingsApi.ListAgents.Response from
// https://docs.envzero.com/api-reference/agents-settings/list-agents.md and
// AgentSettingsApi.GetAgentAssignments.Response from
// https://docs.envzero.com/api-reference/agents-settings/get-agent-assignments-of-projects.md
const agentsFixture = `[
  {"id": "ag-1", "agentKey": "saas", "name": "env0 SaaS", "isSaas": true, "isDefault": true, "status": "ACTIVE",
   "organizationId": "org-1", "createdBy": "auth0|alice", "ipAllowlist": []},
  {"id": "ag-2", "agentKey": "private-eks", "name": "EKS runners", "isSaas": false, "isDefault": false, "status": "DEGRADED",
   "version": "3.1.0", "organizationId": "org-1", "createdAt": "2025-05-05T00:00:00.000Z",
   "ipAllowlist": [{"type": "address", "address": "203.0.113.7"}]}
]`

const agentAssignmentsFixture = `{"defaultAgent": "saas", "projectsAgents": {"p-child": "private-eks"}}`

// Synthetic: the same assignments naming agents by ID, as the Terraform
// provider writes them; no target showed this.
const agentAssignmentsByIDFixture = `{"defaultAgent": "ag-1", "projectsAgents": {"p-child": "ag-2"}}`

func TestAgentAssignments(t *testing.T) {
	routes := projectRoutes()
	routes["GET /agents"] = agentsFixture
	routes["GET /agents/projects-assignments"] = agentAssignmentsFixture

	child := testProject(t, routes, "p-child")
	a, err := child.agent()
	require.NoError(t, err)
	assert.Equal(t, "EKS runners", a.Name.Data)
	assert.Equal(t, "DEGRADED", a.Status.Data)

	parent := testProject(t, routes, "p-parent")
	a, err = parent.agent()
	require.NoError(t, err)
	assert.Equal(t, "saas", a.AgentKey.Data, "a project with no assignment runs on the default agent")
	assert.True(t, a.Version.IsNull())

	projects, err := a.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	assert.Equal(t, "p-parent", projects[0].(*mqlEnv0Project).Id.Data)
}

func TestAgentAssignmentsByID(t *testing.T) {
	routes := projectRoutes()
	routes["GET /agents"] = agentsFixture
	routes["GET /agents/projects-assignments"] = agentAssignmentsByIDFixture

	child := testProject(t, routes, "p-child")
	a, err := child.agent()
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.Equal(t, "EKS runners", a.Name.Data)

	projects, err := a.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	assert.Equal(t, "p-child", projects[0].(*mqlEnv0Project).Id.Data)

	org := testOrganization(t, routes)
	def, err := org.defaultAgent()
	require.NoError(t, err)
	require.NotNil(t, def)
	assert.Equal(t, "saas", def.AgentKey.Data)
}

// Synthetic: agent references by ID and by agent key, and a non-string value;
// no target showed this.
func TestAgentFor(t *testing.T) {
	a := agentAssignmentsRecord{DefaultAgent: "saas", ProjectsAgents: map[string]any{
		"p1": "eks", "p2": "", "p4": float64(7), "p5": nil,
	}}
	assert.Equal(t, "eks", a.agentFor("p1"))
	assert.Equal(t, "saas", a.agentFor("p2"))
	assert.Equal(t, "saas", a.agentFor("p3"))
	assert.Equal(t, "saas", a.agentFor("p4"), "a non-string value falls back to the default agent")
	assert.Equal(t, "saas", a.agentFor("p5"))
	assert.Equal(t, "", (&agentAssignmentsRecord{}).agentFor("p1"))
}

// Synthetic: projectsAgents holding a number does not fail the decode of the
// whole assignment map; no target showed this.
func TestAgentAssignmentsTolerateNonStringValues(t *testing.T) {
	var rec agentAssignmentsRecord
	require.NoError(t, json.Unmarshal([]byte(`{"defaultAgent": "ag-1", "projectsAgents": {"p1": "ag-2", "p2": 3}}`), &rec))
	assert.Equal(t, "ag-2", rec.agentFor("p1"))
	assert.Equal(t, "ag-1", rec.agentFor("p2"))
}

// Synthetic: the per-provider markers of a template record; no target showed
// these combinations.
func TestVcsProvider(t *testing.T) {
	inst := 42.0
	cases := []struct {
		flags vcsFlags
		want  string
	}{
		{vcsFlags{repository: "r", githubInstallationID: &inst}, "github"},
		{vcsFlags{repository: "r", githubEnterprise: true}, "githubEnterprise"},
		{vcsFlags{repository: "r", gitlab: true}, "gitlab"},
		{vcsFlags{repository: "r", gitlab: true, gitlabEnterprise: true}, "gitlabEnterprise"},
		{vcsFlags{repository: "r", bitbucketClientKey: true}, "bitbucket"},
		{vcsFlags{repository: "r", bitbucketServer: true}, "bitbucketServer"},
		{vcsFlags{repository: "r", azureDevops: true}, "azureDevops"},
	}
	for _, tc := range cases {
		got := tc.flags.provider()
		require.NotNil(t, got, tc.want)
		assert.Equal(t, tc.want, *got)
	}
	assert.Nil(t, vcsFlags{repository: "r"}.provider(), "a plain git token or VCS connection")
	assert.Nil(t, vcsFlags{gitlab: true}.provider(), "no repository")
}

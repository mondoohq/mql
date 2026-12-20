// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: BlueprintApi.FindAll.Response from
// https://docs.envzero.com/api-reference/templates/list-templates.md
const templatesFixture = `[
  {"id": "tpl-1", "name": "vpc", "description": "network", "type": "opentofu", "repository": "https://github.com/acme/infra",
   "revision": "main", "path": "vpc", "opentofuVersion": "1.8.5", "organizationId": "org-1",
   "isGitLab": false, "isGitHubEnterprise": true, "githubInstallationId": 123456, "vcsConnectionId": null,
   "sshKeys": [{"id": "ssh-1", "name": "modules"}],
   "retry": {"onDeploy": {"times": 2, "errorRegex": "timeout"}, "onDestroy": null},
   "isAllProjects": false, "projectIds": ["p-parent"], "tags": {"team": ["net", "core"]},
   "createdAt": "2025-01-01T00:00:00.000Z", "isDeleted": false},
  {"id": "tpl-2", "name": "everything", "type": "terraform", "terraformVersion": "1.5.7", "repository": "git@gitlab.example.com:acme/all.git",
   "revision": "v1", "isGitLab": true, "vcsConnectionId": "vcs-1", "isAllProjects": true, "projectIds": [], "sshKeys": [], "retry": {}},
  {"id": "tpl-old", "name": "deleted", "type": "terraform", "isDeleted": true},
  {"id": "ap-1", "name": "an approval policy", "type": "approval-policy"},
  {"id": "cf-1", "name": "a custom flow", "type": "custom-flow"}
]`

func templateRoutes() map[string]string {
	routes := projectRoutes()
	routes["GET /blueprints"] = templatesFixture
	routes["GET /ssh-keys"] = `[{"id": "ssh-1", "name": "modules", "value": "MARKER-SSH-KEY-MATERIAL", "userId": "auth0|alice"}]`
	routes["GET /vcs/connections"] = `[{"id": "vcs-1", "name": "self-hosted gitlab", "type": "GitLabEnterprise", "url": "https://gitlab.example.com",
	  "vcsAgentKey": "private-eks", "accessScope": "organization", "organizationId": "org-1"}]`
	routes["GET /agents"] = agentsFixture
	return routes
}

func TestTemplatesDecode(t *testing.T) {
	runtime, _ := newTestRuntime(t, templateRoutes())
	org := &mqlEnv0Organization{MqlRuntime: runtime}
	org.Id.Data = testOrgID

	list, err := org.templates()
	require.NoError(t, err)
	require.Len(t, list, 2, "deleted templates, approval policies and custom flows are not templates")

	vpc := list[0].(*mqlEnv0Template)
	assert.Equal(t, "opentofu", vpc.Type.Data)
	assert.Equal(t, "1.8.5", vpc.OpentofuVersion.Data)
	assert.True(t, vpc.TerraformVersion.IsNull())
	assert.Equal(t, "githubEnterprise", vpc.VcsProvider.Data)
	assert.Equal(t, int64(123456), vpc.GithubInstallationId.Data)
	assert.Equal(t, int64(2), vpc.RetriesOnDeploy.Data)
	assert.Equal(t, "timeout", vpc.RetryOnDeployOnlyWhenMatchesRegex.Data)
	assert.Equal(t, int64(0), vpc.RetriesOnDestroy.Data)
	assert.True(t, vpc.RetryOnDestroyOnlyWhenMatchesRegex.IsNull())
	assert.Equal(t, map[string]any{"team": []any{"net", "core"}}, vpc.Tags.Data)

	keys, err := vpc.sshKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "modules", keys[0].(*mqlEnv0SshKey).Name.Data)

	vcs, err := vpc.vcsConnection()
	require.NoError(t, err)
	assert.Nil(t, vcs)
	assert.True(t, vpc.VcsConnection.IsNull())

	projects, err := vpc.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)

	all := list[1].(*mqlEnv0Template)
	assert.Equal(t, "gitlab", all.VcsProvider.Data)
	assert.True(t, all.GithubInstallationId.IsNull())
	vcs, err = all.vcsConnection()
	require.NoError(t, err)
	require.NotNil(t, vcs)
	assert.Equal(t, "GitLabEnterprise", vcs.Type.Data)
	agent, err := vcs.agent()
	require.NoError(t, err)
	assert.Equal(t, "EKS runners", agent.Name.Data)

	projects, err = all.projects()
	require.NoError(t, err)
	assert.Len(t, projects, 2, "a template for all projects lists every project")
}

func TestProjectTemplates(t *testing.T) {
	p := testProject(t, templateRoutes(), "p-child")
	list, err := p.templates()
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "tpl-2", list[0].(*mqlEnv0Template).Id.Data)
}

// Synthetic: EnvironmentApi.Environment from
// https://docs.envzero.com/api-reference/environments/list-environments.md
const environmentsFixture = `[
  {"id": "env-1", "name": "prod-vpc", "projectId": "p-parent", "organizationId": "org-1", "userId": "auth0|alice",
   "blueprintId": "tpl-1", "workspaceName": "prod-vpc-ws", "status": "ACTIVE", "driftStatus": "DRIFTED",
   "requiresApproval": true, "continuousDeployment": false, "pullRequestPlanDeployments": true,
   "autoDeployOnPathChangesOnly": true, "vcsPrCommentsEnabled": true, "lifespanEndAt": "2027-01-01T00:00:00.000Z",
   "isRemoteBackend": true, "isRemoteApplyEnabled": false, "isArchived": false, "isLocked": false,
   "ownerTeamId": "team-1", "tags": {"env": ["prod"]},
   "latestDeploymentLog": {"id": "dl-1", "type": "deploy", "status": "SUCCESS", "startedAt": "2026-12-10T12:00:00.000Z",
     "startedBy": "auth0|bob", "blueprintRevision": "abc123"},
   "createdAt": "2025-06-01T00:00:00.000Z", "updatedAt": "2026-12-10T12:10:00.000Z"},
  {"id": "env-2", "name": "dev", "projectId": "p-child", "blueprintId": "tpl-gone", "status": "NEVER_DEPLOYED",
   "ownerTeamId": null}
]`

func environmentRoutes() map[string]string {
	routes := templateRoutes()
	routes["GET /environments"] = environmentsFixture
	routes["GET /organizations/org-1/users"] = usersFixture
	routes["GET /teams/organizations/org-1"] = teamsFixture
	return routes
}

func TestEnvironmentsDecode(t *testing.T) {
	runtime, fs := newTestRuntime(t, environmentRoutes())
	org := &mqlEnv0Organization{MqlRuntime: runtime}
	org.Id.Data = testOrgID

	list, err := org.environments()
	require.NoError(t, err)
	require.Len(t, list, 2)

	prod := list[0].(*mqlEnv0Environment)
	assert.Equal(t, "ACTIVE", prod.Status.Data)
	assert.Equal(t, "DRIFTED", prod.DriftStatus.Data)
	assert.True(t, prod.RequiresApproval.Data)
	assert.False(t, prod.DeployOnPush.Data)
	assert.True(t, prod.RunPlanOnPullRequests.Data)
	assert.True(t, prod.RemoteBackendEnabled.Data)
	assert.Equal(t, "prod-vpc-ws", prod.Workspace.Data)
	assert.Equal(t, 2027, prod.TtlExpiresAt.Data.Year())
	assert.Equal(t, "deploy", prod.LastDeploymentType.Data)
	assert.Equal(t, "abc123", prod.LastDeploymentRevision.Data)

	deployer, err := prod.lastDeployedBy()
	require.NoError(t, err)
	assert.Equal(t, "bob@example.com", deployer.Email.Data)
	creator, err := prod.createdBy()
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", creator.Email.Data)
	team, err := prod.ownerTeam()
	require.NoError(t, err)
	assert.Equal(t, "Platform", team.Name.Data)
	tpl, err := prod.template()
	require.NoError(t, err)
	assert.Equal(t, "vpc", tpl.Name.Data)
	proj, err := prod.project()
	require.NoError(t, err)
	assert.Equal(t, "Production", proj.Name.Data)

	dev := list[1].(*mqlEnv0Environment)
	// absent values read null, not a made-up default
	assert.True(t, dev.RequiresApproval.IsNull())
	assert.True(t, dev.TtlExpiresAt.IsNull())
	assert.True(t, dev.LastDeploymentStatus.IsNull())
	tpl, err = dev.template()
	require.NoError(t, err)
	assert.Nil(t, tpl)
	assert.True(t, dev.Template.IsNull())
	owner, err := dev.ownerTeam()
	require.NoError(t, err)
	assert.Nil(t, owner)

	// the list was read once with the heavy deployment fields left out
	assert.Equal(t, 1, fs.requested["GET /environments"])

	projEnvs, err := proj.environments()
	require.NoError(t, err)
	require.Len(t, projEnvs, 1)
	assert.Equal(t, "env-1", projEnvs[0].(*mqlEnv0Environment).Id.Data)
}

// Synthetic: SchedulingApi drift detection schedule, the shape the Terraform
// provider's env0_environment drift_detection_cron reads; no target showed
// this.
func TestEnvironmentDriftDetection(t *testing.T) {
	routes := environmentRoutes()
	routes["GET /scheduling/drift-detection/environments/env-1"] = `{"cron": "0 * * * *", "enabled": true, "autoDriftRemediation": "CODE_TO_CLOUD"}`
	routes["GET /scheduling/drift-detection/environments/env-3"] = "status:403"
	runtime, fs := newTestRuntime(t, routes)

	env1, err := environmentByID(runtime, "env-1")
	require.NoError(t, err)
	on, err := env1.driftDetectionEnabled()
	require.NoError(t, err)
	assert.True(t, on)
	cron, err := env1.driftDetectionCron()
	require.NoError(t, err)
	assert.Equal(t, "0 * * * *", cron)
	rem, err := env1.autoDriftRemediation()
	require.NoError(t, err)
	assert.Equal(t, "CODE_TO_CLOUD", rem)
	assert.Equal(t, 1, fs.requested["GET /scheduling/drift-detection/environments/env-1"], "one read feeds three fields")

	// no schedule (404): drift detection is off
	env2, err := environmentByID(runtime, "env-2")
	require.NoError(t, err)
	on, err = env2.driftDetectionEnabled()
	require.NoError(t, err)
	assert.False(t, on)
	_, err = env2.driftDetectionCron()
	require.NoError(t, err)
	assert.True(t, env2.DriftDetectionCron.IsNull())

	// a refusal is an error, never "off"
	env3 := &mqlEnv0Environment{MqlRuntime: runtime}
	env3.Id.Data = "env-3"
	_, err = env3.driftDetectionEnabled()
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

// Synthetic: ConfigurationApi.FindVariablesByScope.Response from
// https://docs.envzero.com/api-reference/configuration/list-variables-by-scope.md
// The values are invented secrets; the test proves they are never decoded.
const projectVariablesFixture = `[
  {"id": "var-g", "name": "TF_LOG", "value": "INFO", "scope": "GLOBAL", "scopeId": "org-1", "type": 0, "isSensitive": false},
  {"id": "var-p1", "name": "DB_PASSWORD", "value": "MARKER-VARIABLE-VALUE", "scope": "PROJECT", "scopeId": "p-child",
   "type": 1, "isSensitive": false, "isReadonly": true, "isRequired": true, "regex": "^.{12,}$",
   "overwrites": {"value": "MARKER-OVERWRITE-VALUE", "isSensitive": false}},
  {"id": "var-p2", "name": "region", "value": "eu-west-1", "scope": "PROJECT", "scopeId": "p-child", "type": 1,
   "isSensitive": false, "schema": {"type": "string", "enum": ["eu-west-1", "us-east-1"], "format": "HCL"}},
  {"id": "var-parent", "name": "PARENT_ONLY", "value": "x", "scope": "PROJECT", "scopeId": "p-parent", "type": 0}
]`

func TestConfigurationVariablesFilterAndNeverHoldValues(t *testing.T) {
	routes := environmentRoutes()
	routes["GET /configuration?projectId=p-child"] = projectVariablesFixture
	routes["GET /configuration"] = `[{"id": "var-g", "name": "TF_LOG", "value": "INFO", "scope": "GLOBAL", "scopeId": "org-1", "type": 0}]`
	p := testProject(t, routes, "p-child")

	vars, err := p.configurationVariables()
	require.NoError(t, err)
	require.Len(t, vars, 2, "inherited global and parent project variables are not the project's own")

	pw := vars[0].(*mqlEnv0ConfigurationVariable)
	assert.Equal(t, "DB_PASSWORD", pw.Name.Data)
	assert.Equal(t, "PROJECT", pw.Scope.Data)
	assert.Equal(t, "terraform", pw.Type.Data)
	assert.False(t, pw.Sensitive.Data)
	assert.True(t, pw.ReadOnly.Data)
	assert.True(t, pw.Required.Data)
	assert.True(t, pw.Format.IsNull())
	assert.Equal(t, []any{}, pw.EnumValues.Data)
	proj, err := pw.project()
	require.NoError(t, err)
	assert.Equal(t, "p-child", proj.Id.Data)
	env, err := pw.environment()
	require.NoError(t, err)
	assert.Nil(t, env)

	region := vars[1].(*mqlEnv0ConfigurationVariable)
	assert.Equal(t, "HCL", region.Format.Data)
	assert.Equal(t, []any{"eu-west-1", "us-east-1"}, region.EnumValues.Data)

	// No field of any variable carries a value.
	for _, v := range vars {
		cv := v.(*mqlEnv0ConfigurationVariable)
		b, err := json.Marshal([]any{cv.Name.Data, cv.Description.Data, cv.Regex.Data, cv.Format.Data, cv.EnumValues.Data})
		require.NoError(t, err)
		assert.NotContains(t, string(b), "MARKER-VARIABLE-VALUE")
		assert.NotContains(t, string(b), "MARKER-OVERWRITE-VALUE")
	}

	var recs []configurationVariableRecord
	require.NoError(t, json.Unmarshal([]byte(projectVariablesFixture), &recs))
	b, err := json.Marshal(recs)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(b), "MARKER-VARIABLE-VALUE"), "the record type has no field a value can land in")

	org := &mqlEnv0Organization{MqlRuntime: p.MqlRuntime}
	global, err := org.configurationVariables()
	require.NoError(t, err)
	require.Len(t, global, 1)
	assert.Equal(t, "environment", global[0].(*mqlEnv0ConfigurationVariable).Type.Data)
}

func TestVariableType(t *testing.T) {
	zero, one, two := 0, 1, 2
	assert.Equal(t, "environment", *variableType(&zero))
	assert.Equal(t, "terraform", *variableType(&one))
	assert.Nil(t, variableType(&two))
	assert.Nil(t, variableType(nil))
}

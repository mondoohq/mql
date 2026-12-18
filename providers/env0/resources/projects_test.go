// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: ProjectApi.FindByOrganizationId.Response from
// https://docs.envzero.com/api-reference/projects/list-projects.md
const projectsFixture = `[
  {"id": "p-parent", "name": "Production", "description": "prod accounts", "tags": ["prod"], "organizationId": "org-1",
   "isArchived": false, "hierarchy": "p-parent"},
  {"id": "p-child", "name": "Payments", "organizationId": "org-1", "parentProjectId": "p-parent",
   "isArchived": false, "hierarchy": "p-parent|p-child"}
]`

// Synthetic: EnvironmentApi.Policy from
// https://docs.envzero.com/api-reference/projects/get-policy.md
const policyFixture = `{
  "id": "pol-1", "projectId": "p-parent", "organizationId": "org-1", "updatedBy": "auth0|alice",
  "numberOfEnvironments": null, "numberOfEnvironmentsTotal": 25,
  "maxTtl": "inherit", "defaultTtl": null,
  "requiresApprovalDefault": true, "includeCostEstimation": true, "skipApplyWhenPlanIsEmpty": false,
  "disableDestroyEnvironments": true, "forceCheckoutOnTtlDestroy": false, "skipRedundantDeployments": false,
  "continuousDeploymentDefault": false, "runPullRequestPlanDefault": true, "vcsPrCommentsEnabledDefault": true,
  "forceRemoteBackend": true, "driftDetectionEnabled": true, "driftDetectionCron": "0 4 * * *",
  "outputsAsInputsEnabled": false, "autoDriftRemediation": "DISABLED"
}`

func projectRoutes() map[string]string {
	return map[string]string{
		"GET /organizations": organizationsFixture,
		"GET /projects":      projectsFixture,
		"GET /policies":      policyFixture,
	}
}

func testProject(t *testing.T, routes map[string]string, id string) *mqlEnv0Project {
	t.Helper()
	runtime, _ := newTestRuntime(t, routes)
	p, err := projectByID(runtime, id)
	require.NoError(t, err)
	require.NotNil(t, p)
	return p
}

func TestProjectHierarchy(t *testing.T) {
	parent := testProject(t, projectRoutes(), "p-parent")
	assert.Equal(t, []any{"prod"}, parent.Tags.Data)

	p, err := parent.parentProject()
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.True(t, parent.ParentProject.IsNull())

	subs, err := parent.subProjects()
	require.NoError(t, err)
	require.Len(t, subs, 1)
	child := subs[0].(*mqlEnv0Project)
	assert.Equal(t, "Payments", child.Name.Data)
	// an absent tag list reads as empty, not null
	assert.Equal(t, []any{}, child.Tags.Data)

	back, err := child.parentProject()
	require.NoError(t, err)
	assert.Equal(t, "p-parent", back.Id.Data)
}

func TestProjectPolicyDecode(t *testing.T) {
	p := testProject(t, projectRoutes(), "p-parent")
	pol, err := p.policy()
	require.NoError(t, err)
	assert.True(t, pol.RequiresApprovalDefault.Data)
	assert.True(t, pol.DriftDetectionEnabled.Data)
	assert.Equal(t, "0 4 * * *", pol.DriftDetectionCron.Data)
	assert.Equal(t, "DISABLED", pol.AutoDriftRemediation.Data)
	assert.Equal(t, "inherit", pol.MaxTtl.Data)
	assert.True(t, pol.MaxTtlHours.IsNull(), "inherit is no fixed duration")
	assert.True(t, pol.DefaultTtl.IsNull())
	assert.True(t, pol.DefaultTtlHours.IsNull())
	// null limit means no limit, which must not read as 0
	assert.True(t, pol.NumberOfEnvironments.IsNull())
	assert.Equal(t, int64(25), pol.NumberOfEnvironmentsTotal.Data)
	assert.True(t, pol.DestroyEnvironmentsDisabled.Data)
	assert.True(t, pol.ForceRemoteBackend.Data)
	assert.True(t, pol.RunPullRequestPlanDefault.Data)
	assert.False(t, pol.ContinuousDeploymentDefault.Data)
}

func TestProjectPolicyRefused(t *testing.T) {
	routes := projectRoutes()
	routes["GET /policies"] = "status:403"
	p := testProject(t, routes, "p-parent")
	_, err := p.policy()
	assert.True(t, errors.Is(err, llx.ErrForbidden), "a refused policy read must not look like a permissive policy")
}

// Synthetic: CostApi.Budget from
// https://docs.envzero.com/api-reference/cost/get-a-projects-budget.md
func TestProjectBudget(t *testing.T) {
	t.Run("set", func(t *testing.T) {
		routes := projectRoutes()
		routes["GET /costs/project/p-parent/budget"] = `{"id": "b-1", "projectId": "p-parent", "amount": 1500.5, "timeframe": "MONTHLY", "thresholds": [50, 80, 100]}`
		p := testProject(t, routes, "p-parent")
		b, err := p.budget()
		require.NoError(t, err)
		require.NotNil(t, b)
		assert.Equal(t, 1500.5, b.Amount.Data)
		assert.Equal(t, "MONTHLY", b.Timeframe.Data)
		assert.Equal(t, []any{int64(50), int64(80), int64(100)}, b.Thresholds.Data)
	})

	// Synthetic: a project with no budget; no target showed which of these env0 answers.
	for name, body := range map[string]string{"404": "", "null body": "null", "empty object": "{}"} {
		t.Run(name, func(t *testing.T) {
			routes := projectRoutes()
			if body != "" {
				routes["GET /costs/project/p-parent/budget"] = body
			}
			p := testProject(t, routes, "p-parent")
			b, err := p.budget()
			require.NoError(t, err)
			assert.Nil(t, b)
			assert.True(t, p.Budget.IsNull())
		})
	}

	t.Run("refused", func(t *testing.T) {
		routes := projectRoutes()
		routes["GET /costs/project/p-parent/budget"] = "status:403"
		p := testProject(t, routes, "p-parent")
		_, err := p.budget()
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})
}

// Synthetic: NotificationsApi.ProjectNotificationSetting from
// https://docs.envzero.com/api-reference/notifications/get-notification-endpoint-settings.md
// and NotificationsApi.NotificationEndpointWithoutSecret from
// https://docs.envzero.com/api-reference/notifications/list-notification-endpoints.md
func TestProjectNotifications(t *testing.T) {
	routes := projectRoutes()
	routes["GET /notifications/projects/p-parent"] = `[{"id": "npa-1", "notificationEndpointId": "ne-1",
	  "eventNames": ["deployFailed", "driftDetected"], "createdBy": "auth0|alice"}]`
	routes["GET /notifications/endpoints"] = `[{"id": "ne-1", "name": "ops channel", "type": "Slack",
	  "value": "https://example.invalid/hook/MARKER-HOOK-PATH", "organizationId": "org-1", "createdBy": "auth0|alice"}]`
	p := testProject(t, routes, "p-parent")

	list, err := p.notificationAssignments()
	require.NoError(t, err)
	require.Len(t, list, 1)
	a := list[0].(*mqlEnv0NotificationProjectAssignment)
	assert.Equal(t, []any{"deployFailed", "driftDetected"}, a.EventNames.Data)
	n, err := a.notification()
	require.NoError(t, err)
	assert.Equal(t, "Slack", n.Type.Data)
	assert.Equal(t, "ops channel", n.Name.Data)
}

// Synthetic: ConfigurationApi.DeploymentCredentialsToProject from
// https://docs.envzero.com/api-reference/configuration/list-deployment-credentials-by-project-id.md
func TestProjectCredentials(t *testing.T) {
	routes := projectRoutes()
	routes["GET /credentials/deployment/project/p-parent"] = `{"credentialIds": ["cred-1", "cred-missing"]}`
	routes["GET /credentials"] = credentialsFixture
	p := testProject(t, routes, "p-parent")

	creds, err := p.credentials()
	require.NoError(t, err)
	require.Len(t, creds, 1, "an ID the organization list does not have is skipped")
	assert.Equal(t, "AWS_OIDC", creds[0].(*mqlEnv0Credential).Type.Data)
}

// Synthetic: the organization lists are shared by every reference resolved
// against them; no target showed this.
func TestOrganizationListsAreReadOnce(t *testing.T) {
	runtime, fs := newTestRuntime(t, projectRoutes())
	for i := 0; i < 3; i++ {
		parent, err := projectByID(runtime, "p-parent")
		require.NoError(t, err)
		subs, err := parent.subProjects()
		require.NoError(t, err)
		require.Len(t, subs, 1)
		child := subs[0].(*mqlEnv0Project)
		none, err := child.subProjects()
		require.NoError(t, err)
		assert.Empty(t, none)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	assert.Equal(t, 1, fs.requested["GET /projects"])
}

// Synthetic: a failed list read is not kept; no target showed this.
func TestFailedListIsRetriedOnNextUse(t *testing.T) {
	routes := projectRoutes()
	routes["GET /projects"] = "status:403"
	runtime, fs := newTestRuntime(t, routes)
	_, err := projectByID(runtime, "p-parent")
	require.Error(t, err)
	_, err = projectByID(runtime, "p-parent")
	require.Error(t, err)
	fs.mu.Lock()
	defer fs.mu.Unlock()
	assert.Equal(t, 2, fs.requested["GET /projects"])
}

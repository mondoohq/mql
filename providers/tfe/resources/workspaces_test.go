// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/hashicorp/go-tfe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtureWorkspaces returns the two fixture workspaces: ws-6jrRyVDv1J8zQMB5
// (agent execution, locked, no VCS) and ws-2HRvNs49EWPjDqT1 (VCS-linked,
// auto-apply).
func fixtureWorkspaces(t *testing.T, org *mqlTfeOrganization) (*mqlTfeWorkspace, *mqlTfeWorkspace) {
	t.Helper()
	list, err := org.workspaces()
	require.NoError(t, err)
	require.Len(t, list, 2)
	return list[0].(*mqlTfeWorkspace), list[1].(*mqlTfeWorkspace)
}

func workspaceRoutes() map[string]fixtureRoute {
	routes := orgRoutes()
	routes["workspaces/ws-6jrRyVDv1J8zQMB5/vars"] = routeVariables
	routes["team-workspaces"] = routeTeamAccess
	routes["team-workspaces|ws-2HRvNs49EWPjDqT1"] = routeTeamAccessProduction
	routes["team-projects"] = routeTeamProjects
	routes["team-projects|prj-YoriCxAawTMDLswn"] = routeEmptyList
	routes["varsets/varset-kjkN545LH2Sfercv/relationships/vars"] = routeVarsetVars
	routes["workspaces/ws-6jrRyVDv1J8zQMB5/relationships/remote-state-consumers"] = routeRemoteStateConsumers
	return routes
}

func TestWorkspaceFieldsFromFixture(t *testing.T) {
	// Synthetic: from workspaces.json, see routeWorkspaces.
	org, fs := fixtureOrg(t, workspaceRoutes())
	agent, vcs := fixtureWorkspaces(t, org)

	assert.Equal(t, "workspace-1", agent.Name.Data)
	assert.Equal(t, "agent", agent.ExecutionMode.Data)
	assert.Equal(t, "1.9.4", agent.TerraformVersion.Data)
	assert.False(t, agent.AutoApply.Data)
	assert.True(t, agent.Locked.Data)
	assert.Equal(t, int64(10), agent.ResourceCount.Data)
	assert.Equal(t, []any{}, agent.TagNames.Data)
	assert.True(t, agent.VcsRepo.IsNull(), "a workspace without a repository has a null vcsRepo")
	require.NotNil(t, agent.CreatedAt.Data)
	assert.Equal(t, time.Date(2024, 9, 4, 18, 28, 34, 483000000, time.UTC), agent.CreatedAt.Data.UTC())

	assert.True(t, vcs.AutoApply.Data)
	assert.Equal(t, []any{"prod"}, vcs.TagNames.Data)
	repo := vcs.VcsRepo.Data.(map[string]any)
	assert.Equal(t, "hashicorp/infra", repo["identifier"])
	assert.Equal(t, "main", repo["branch"])
	assert.Equal(t, "github", repo["serviceProvider"])
	assert.NotContains(t, repo, "oauthTokenId")

	assert.Equal(t, "terraform", agent.SourceName.Data)
	require.NotNil(t, agent.AutoDestroyAt.Data)
	assert.Equal(t, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), agent.AutoDestroyAt.Data.UTC())
	assert.Equal(t, "14d", agent.AutoDestroyActivityDuration.Data)
	assert.False(t, agent.InheritsProjectAutoDestroy.Data)
	assert.Equal(t, map[string]any{"env": "dev", "owner": ""}, agent.Tags.Data, "a tag without a value maps to the empty string")

	assert.Nil(t, vcs.AutoDestroyAt.Data, "no scheduled destroy is null, not year 1")
	assert.True(t, vcs.AutoDestroyActivityDuration.IsNull(), "an absent inactivity period is null")
	assert.True(t, vcs.InheritsProjectAutoDestroy.Data)
	assert.True(t, vcs.Tags.IsNull(), "a workspace without a tag bindings relationship has null tags")

	assert.Contains(t, fs.query["organizations/hashicorp/workspaces"][0], "include=current_run%2Ceffective_tag_bindings")
}

func TestWorkspaceReferencesFromFixture(t *testing.T) {
	// Synthetic: from workspaces.json, projects.json, ssh_keys.json and oauth_clients.json.
	org, fs := fixtureOrg(t, workspaceRoutes())
	agent, vcs := fixtureWorkspaces(t, org)

	p, err := agent.project()
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, "Default Project", p.Name.Data)

	key, err := agent.sshKey()
	require.NoError(t, err)
	require.NotNil(t, key)
	assert.Equal(t, "sshkey-GxrePWre1Ezug7aM", key.Id.Data)

	key, err = vcs.sshKey()
	require.NoError(t, err)
	assert.Nil(t, key)
	assert.True(t, vcs.SshKey.IsNull())

	// The VCS-linked workspace's project is not in the project list.
	p, err = vcs.project()
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.True(t, vcs.Project.IsNull())

	oc, err := vcs.vcsOauthClient()
	require.NoError(t, err)
	require.NotNil(t, oc)
	assert.Equal(t, "oc-XKFwG6ggfA9n7t1K", oc.Id.Data)

	oc, err = agent.vcsOauthClient()
	require.NoError(t, err)
	assert.Nil(t, oc)
	assert.True(t, agent.VcsOauthClient.IsNull())

	run, err := agent.currentRun()
	require.NoError(t, err)
	require.NotNil(t, run)
	assert.Equal(t, "run-hjy7ndEkmCtn31ps", run.Id.Data)
	assert.Equal(t, "pending", run.Status.Data)
	assert.Equal(t, "tfe-api", run.Source.Data)
	assert.Equal(t, "Custom message", run.Message.Data)
	assert.False(t, run.IsDestroy.Data)
	assert.Equal(t, 0, fs.count("runs/run-hjy7ndEkmCtn31ps"), "an included run costs no request")

	run, err = vcs.currentRun()
	require.NoError(t, err)
	assert.Nil(t, run)
	assert.True(t, vcs.CurrentRun.IsNull())

	// Projects list the workspaces that name them.
	projects, err := org.projects()
	require.NoError(t, err)
	ws, err := projects[0].(*mqlTfeProject).workspaces()
	require.NoError(t, err)
	require.Len(t, ws, 1)
	assert.Equal(t, "ws-6jrRyVDv1J8zQMB5", ws[0].(*mqlTfeWorkspace).Id.Data)

	assert.Equal(t, 1, fs.count("organizations/hashicorp/workspaces"))
	assert.Equal(t, 1, fs.count("organizations/hashicorp/projects"))
}

func TestWorkspaceVariablesNeverCarryValues(t *testing.T) {
	// Synthetic: from variables.json, see routeVariables.
	org, _ := fixtureOrg(t, workspaceRoutes())
	agent, _ := fixtureWorkspaces(t, org)

	vars, err := agent.variables()
	require.NoError(t, err)
	require.Len(t, vars, 1)
	v := vars[0].(*mqlTfeVariable)
	assert.Equal(t, "name", v.Key.Data)
	assert.Equal(t, "terraform", v.Category.Data)
	assert.False(t, v.Sensitive.Data)
	assert.False(t, v.Hcl.Data)
	assert.Equal(t, "some description", v.Description.Data)
	// The documented value of this non-sensitive variable is "hello".
	assert.NotContains(t, dumpResource(v), "hello", "a variable's value is never read into a field")
}

func TestWorkspaceVariableSetsFromFixture(t *testing.T) {
	// Synthetic: from varsets.json and varset_vars.json, see routeVarsets.
	org, fs := fixtureOrg(t, workspaceRoutes())
	agent, _ := fixtureWorkspaces(t, org)

	sets, err := agent.variableSets()
	require.NoError(t, err)
	require.Len(t, sets, 1)
	set := sets[0].(*mqlTfeVariableSet)
	assert.Equal(t, "MyVarset", set.Name.Data)
	assert.False(t, set.Global.Data)

	ws, err := set.workspaces()
	require.NoError(t, err)
	require.Len(t, ws, 1, "a workspace outside the organization's list is left out")
	assert.Equal(t, "ws-6jrRyVDv1J8zQMB5", ws[0].(*mqlTfeWorkspace).Id.Data)

	projects, err := set.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	assert.Equal(t, "Infrastructure Project", projects[0].(*mqlTfeProject).Name.Data)

	vars, err := set.variables()
	require.NoError(t, err)
	require.Len(t, vars, 1)
	assert.Equal(t, "region", vars[0].(*mqlTfeVariable).Key.Data)
	assert.NotContains(t, dumpResource(vars[0]), "FIXTURE-VARIABLE-VALUE", "a variable's value is never read into a field")

	assert.Contains(t, fs.query["organizations/hashicorp/varsets"][0], "include=workspaces%2Cprojects")
	assert.Equal(t, 0, fs.count("workspaces/ws-6jrRyVDv1J8zQMB5/varsets"), "the sets come from the organization list")

	// The second workspace is in neither the set's workspaces nor its project.
	_, vcs := fixtureWorkspaces(t, org)
	sets, err = vcs.variableSets()
	require.NoError(t, err)
	assert.Empty(t, sets)
}

func TestVariableSetAppliesTo(t *testing.T) {
	// Synthetic: the scopes of the variable sets documentation.
	ws := func(id string) *tfe.Workspace { return &tfe.Workspace{ID: id} }
	prj := func(id string) *tfe.Project { return &tfe.Project{ID: id} }

	assert.True(t, variableSetAppliesTo(&tfe.VariableSet{Global: true}, "ws-1", ""))
	direct := &tfe.VariableSet{Workspaces: []*tfe.Workspace{nil, ws("ws-1")}}
	assert.True(t, variableSetAppliesTo(direct, "ws-1", ""))
	assert.False(t, variableSetAppliesTo(direct, "ws-2", "prj-1"))
	byProject := &tfe.VariableSet{Projects: []*tfe.Project{nil, prj("prj-1")}}
	assert.True(t, variableSetAppliesTo(byProject, "ws-9", "prj-1"))
	assert.False(t, variableSetAppliesTo(byProject, "ws-9", "prj-2"))
	assert.False(t, variableSetAppliesTo(byProject, "ws-9", ""), "a workspace without a project matches no project")
	assert.False(t, variableSetAppliesTo(&tfe.VariableSet{}, "ws-1", "prj-1"), "an unattached set applies nowhere")
}

func TestTeamReverseAccessFromFixture(t *testing.T) {
	// Synthetic: from team_access_production.json and team_projects.json, see routeTeamAccessProduction.
	org, fs := fixtureOrg(t, workspaceRoutes())
	_, vcs := fixtureWorkspaces(t, org)
	teams, err := org.teams()
	require.NoError(t, err)
	team := teams[0].(*mqlTfeTeam)

	access, err := team.workspaceAccess()
	require.NoError(t, err)
	require.Len(t, access, 1, "the other workspace's entry belongs to another team")
	a := access[0].(*mqlTfeTeamAccess)
	assert.Equal(t, "write", a.Access.Data)
	ws, err := a.workspace()
	require.NoError(t, err)
	assert.Same(t, vcs, ws)

	// The workspace's own list is the one the team already read.
	own, err := vcs.teamAccess()
	require.NoError(t, err)
	require.Len(t, own, 1)
	assert.Same(t, a, own[0])
	assert.Equal(t, 2, fs.count("team-workspaces"), "one request per workspace, shared by both directions")

	projectAccess, err := team.projectAccess()
	require.NoError(t, err)
	require.Len(t, projectAccess, 1)
	pa := projectAccess[0].(*mqlTfeTeamProjectAccess)
	assert.Equal(t, "tprj-TLznAnYdcsD2Dcmm", pa.Id.Data)
	assert.Equal(t, 2, fs.count("team-projects"))
}

func TestTeamAccessFromFixture(t *testing.T) {
	// Synthetic: from team_access.json, see routeTeamAccess.
	org, fs := fixtureOrg(t, workspaceRoutes())
	agent, _ := fixtureWorkspaces(t, org)

	list, err := agent.teamAccess()
	require.NoError(t, err)
	require.Len(t, list, 1)
	a := list[0].(*mqlTfeTeamAccess)
	assert.Equal(t, "custom", a.Access.Data)
	perms := a.Permissions.Data.(map[string]any)
	assert.Equal(t, "apply", perms["runs"])
	assert.Equal(t, "none", perms["variables"])
	assert.Equal(t, "none", perms["stateVersions"])
	assert.Equal(t, false, perms["workspaceLocking"])
	assert.True(t, a.CanApply.Data, "a custom level with runs apply can apply")
	assert.Contains(t, fs.query["team-workspaces"][0], "filter%5Bworkspace%5D%5Bid%5D=ws-6jrRyVDv1J8zQMB5")

	// The documented team and workspace are not in the fixture organization's lists.
	team, err := a.team()
	require.NoError(t, err)
	assert.Nil(t, team)
	assert.True(t, a.Team.IsNull())
	ws, err := a.workspace()
	require.NoError(t, err)
	assert.Nil(t, ws)
	assert.True(t, a.Workspace.IsNull())
}

func TestTeamProjectAccessFromFixture(t *testing.T) {
	// Synthetic: from team_projects.json, see routeTeamProjects.
	org, fs := fixtureOrg(t, workspaceRoutes())
	projects, err := org.projects()
	require.NoError(t, err)
	project := projects[0].(*mqlTfeProject)

	list, err := project.teamAccess()
	require.NoError(t, err)
	require.Len(t, list, 1)
	a := list[0].(*mqlTfeTeamProjectAccess)
	assert.Equal(t, "read", a.Access.Data)
	assert.Equal(t, map[string]any{"settings": "read", "teams": "none", "variableSets": ""}, a.ProjectAccess.Data)
	wa := a.WorkspaceAccess.Data.(map[string]any)
	assert.Equal(t, "read", wa["runs"])
	assert.Equal(t, false, wa["delete"])
	assert.False(t, a.CanApply.Data, "a read level cannot apply")
	assert.Contains(t, fs.query["team-projects"][0], "filter%5Bproject%5D%5Bid%5D=prj-W6k9K23oSXRHGpj3")

	team, err := a.team()
	require.NoError(t, err)
	require.NotNil(t, team)
	assert.Equal(t, "team-creation-test", team.Name.Data)
	p, err := a.project()
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, project.Id.Data, p.Id.Data)
}

func TestWorkspaceRemoteStateConsumersFromFixture(t *testing.T) {
	// Synthetic: from remote_state_consumers.json, see routeRemoteStateConsumers.
	org, fs := fixtureOrg(t, workspaceRoutes())
	agent, vcs := fixtureWorkspaces(t, org)

	consumers, err := agent.remoteStateConsumers()
	require.NoError(t, err)
	require.Len(t, consumers, 1)
	assert.Same(t, vcs, consumers[0], "a consumer is the workspace of the organization list, not a stub")
	assert.False(t, agent.GlobalRemoteState.Data)

	path := "workspaces/ws-6jrRyVDv1J8zQMB5/relationships/remote-state-consumers"
	assert.Contains(t, fs.query[path][0], "page%5Bnumber%5D=1", "the list is paged")
	assert.Equal(t, 1, fs.count("organizations/hashicorp/workspaces"), "consumers resolve through the cached list")
}

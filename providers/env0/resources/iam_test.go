// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
)

// Synthetic: OrganizationApi.GetUsers.Response from
// https://docs.envzero.com/api-reference/organization/list-users.md
const usersFixture = `[
  {"user": {"user_id": "auth0|alice", "email": "alice@example.com", "name": "Alice A", "given_name": "Alice", "family_name": "A",
            "created_at": "2024-01-01T00:00:00.000Z", "last_login": "2026-12-01T09:00:00.000Z", "blocked": false},
   "role": "Admin", "status": "Active"},
  {"user": {"user_id": "auth0|bob", "email": "bob@example.com", "name": "Bob B"},
   "role": "role-ops", "status": "Invited"}
]`

// Synthetic: RolesApi.FindAll.Response from
// https://docs.envzero.com/api-reference/roles/get-all-roles.md
const rolesFixture = `[
  {"id": "role-ops", "name": "Operators", "permissions": ["RUN_PLAN", "RUN_APPLY", "MANAGE_CREDENTIALS"], "isDefaultRole": false},
  {"id": "role-view", "name": "Read only", "permissions": ["VIEW_AGENTS"], "isDefaultRole": true}
]`

// Synthetic: TeamApi.GetTeams.Response (paged envelope) from
// https://docs.envzero.com/api-reference/teams/list-teams.md
const teamsFixture = `{"teams": [
  {"id": "team-1", "organizationId": "org-1", "name": "Platform", "description": "Platform engineers", "isDefaultTeam": false,
   "users": [{"user_id": "auth0|alice"}, {"user_id": "auth0|gone"}]}
]}`

// Synthetic: RolesApi.GetTeamRoleAssignments.Response from
// https://docs.envzero.com/api-reference/roles/get-team-role-assignments.md
const teamAssignmentsOrgFixture = `[{"id": "tra-1", "teamId": "team-1", "role": "Admin", "organizationId": "org-1", "inherited": false}]`
const teamAssignmentsProjectFixture = `[
  {"id": "tra-2", "teamId": "team-1", "role": "role-ops", "projectId": "p-parent", "inherited": true}
]`

func iamRoutes() map[string]string {
	return map[string]string{
		"GET /organizations":                             organizationsFixture,
		"GET /organizations/org-1/users":                 usersFixture,
		"GET /roles":                                     rolesFixture,
		"GET /teams/organizations/org-1":                 teamsFixture,
		"GET /roles/assignments/teams":                   teamAssignmentsOrgFixture,
		"GET /roles/assignments/teams?projectId=p-child": teamAssignmentsProjectFixture,
		"GET /projects":                                  projectsFixture,
	}
}

func TestUsersDecode(t *testing.T) {
	runtime, _ := newTestRuntime(t, iamRoutes())
	org := &mqlEnv0Organization{MqlRuntime: runtime}
	org.Id.Data = testOrgID

	users, err := org.users()
	require.NoError(t, err)
	require.Len(t, users, 2)

	alice := users[0].(*mqlEnv0User)
	assert.Equal(t, "auth0|alice", alice.Id.Data)
	assert.Equal(t, "alice@example.com", alice.Email.Data)
	assert.Equal(t, "Alice", alice.GivenName.Data)
	assert.Equal(t, "Admin", alice.Role.Data)
	assert.Equal(t, "Active", alice.Status.Data)
	assert.Equal(t, 2026, alice.LastLoginAt.Data.Year())
	role, err := alice.customRole()
	require.NoError(t, err)
	assert.Nil(t, role, "the built-in Admin role resolves to no custom role")
	assert.True(t, alice.CustomRole.IsNull())

	bob := users[1].(*mqlEnv0User)
	assert.Equal(t, "Invited", bob.Status.Data)
	// absent timestamps read null, not year 1
	assert.True(t, bob.LastLoginAt.IsNull())
	role, err = bob.customRole()
	require.NoError(t, err)
	require.NotNil(t, role)
	assert.Equal(t, "Operators", role.Name.Data)
	assert.Equal(t, []any{"RUN_PLAN", "RUN_APPLY", "MANAGE_CREDENTIALS"}, role.Permissions.Data)
}

func TestTeamUsersSkipUnknownMembers(t *testing.T) {
	runtime, _ := newTestRuntime(t, iamRoutes())
	org := &mqlEnv0Organization{MqlRuntime: runtime}
	org.Id.Data = testOrgID

	teams, err := org.teams()
	require.NoError(t, err)
	require.Len(t, teams, 1)
	team := teams[0].(*mqlEnv0Team)
	assert.Equal(t, "Platform", team.Name.Data)

	members, err := team.members()
	require.NoError(t, err)
	require.Len(t, members, 1, "a member who left the organization is skipped")
	assert.Equal(t, "auth0|alice", members[0].(*mqlEnv0User).Id.Data)

	assignments, err := team.roleAssignments()
	require.NoError(t, err)
	require.Len(t, assignments, 1)
	a := assignments[0].(*mqlEnv0TeamRoleAssignment)
	assert.Equal(t, "ORGANIZATION", a.Scope.Data)
	assert.Equal(t, "Admin", a.Role.Data)
	p, err := a.project()
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.True(t, a.Project.IsNull())
}

// The same team holds roles on the organization and on a project. The two
// assignments must stay two resources: a shared __id would make the cache
// return the first one for the second.
func TestTeamRoleAssignmentIDsAreDistinctAcrossScopes(t *testing.T) {
	runtime, _ := newTestRuntime(t, iamRoutes())

	orgLevel, err := teamRoleAssignments(runtime, scopeOrganization, testOrgID)
	require.NoError(t, err)
	projectLevel, err := teamRoleAssignments(runtime, scopeProject, "p-child")
	require.NoError(t, err)
	require.Len(t, orgLevel, 1)
	require.Len(t, projectLevel, 1)

	o := orgLevel[0].(*mqlEnv0TeamRoleAssignment)
	p := projectLevel[0].(*mqlEnv0TeamRoleAssignment)
	assert.NotEqual(t, o.MqlID(), p.MqlID())
	assert.Equal(t, "Admin", o.Role.Data)
	assert.Equal(t, "role-ops", p.Role.Data)
	assert.True(t, p.Inherited.Data)

	// An inherited assignment names the parent project in its record; the
	// accessor answers with the project that was asked about.
	proj, err := p.project()
	require.NoError(t, err)
	require.NotNil(t, proj)
	assert.Equal(t, "p-child", proj.Id.Data)

	role, err := p.customRole()
	require.NoError(t, err)
	require.NotNil(t, role)
	assert.Equal(t, "role-ops", role.Id.Data)
}

// Synthetic: ProjectApi.GetProjectUsers.Response from
// https://docs.envzero.com/api-reference/projects/get-users-with-access-to-project.md
// and RolesApi.GetUserRoleAssignments.Response from
// https://docs.envzero.com/api-reference/roles/get-user-role-assignments.md
func TestUserRoleAssignments(t *testing.T) {
	routes := iamRoutes()
	routes["GET /projects/p-child/users"] = `[
	  {"userId": "auth0|alice", "role": "Admin", "accessSource": "organization_admin", "inherited": false},
	  {"userId": "auth0|bob", "role": "Deployer", "accessSource": "team_assignment", "teamId": "team-1", "teamName": "Platform", "inherited": false},
	  {"userId": "auth0|bob", "role": "Viewer", "accessSource": "project_assignment", "inherited": true}
	]`
	routes["GET /roles/assignments/users"] = `[{"id": "ura-1", "userId": "auth0|bob", "role": "Planner", "environmentId": "env-1"}]`
	runtime, _ := newTestRuntime(t, routes)

	proj, err := projectUserRoleAssignments(runtime, "p-child")
	require.NoError(t, err)
	require.Len(t, proj, 3, "the same user through two sources is two assignments")

	viaTeam := proj[1].(*mqlEnv0UserRoleAssignment)
	assert.Equal(t, "team_assignment", viaTeam.AccessSource.Data)
	team, err := viaTeam.team()
	require.NoError(t, err)
	require.NotNil(t, team)
	assert.Equal(t, "team-1", team.Id.Data)
	user, err := viaTeam.user()
	require.NoError(t, err)
	assert.Equal(t, "bob@example.com", user.Email.Data)

	direct := proj[2].(*mqlEnv0UserRoleAssignment)
	assert.True(t, direct.Inherited.Data)
	noTeam, err := direct.team()
	require.NoError(t, err)
	assert.Nil(t, noTeam)
	assert.True(t, direct.Team.IsNull())

	env, err := environmentUserRoleAssignments(runtime, "env-1")
	require.NoError(t, err)
	require.Len(t, env, 1)
	e := env[0].(*mqlEnv0UserRoleAssignment)
	assert.Equal(t, "ENVIRONMENT", e.Scope.Data)
	assert.Equal(t, "environment_assignment", e.AccessSource.Data)
	assert.Equal(t, "Planner", e.Role.Data)
	p, err := e.project()
	require.NoError(t, err)
	assert.Nil(t, p)
}

// Synthetic: project user lists as in TestUserRoleAssignments; the parent
// project refuses the read. No target showed this.
func TestUserTeamsAndRoleAssignments(t *testing.T) {
	routes := iamRoutes()
	routes["GET /projects/p-parent/users"] = "status:403"
	routes["GET /projects/p-child/users"] = `[
	  {"userId": "auth0|alice", "role": "Admin", "accessSource": "organization_admin", "inherited": false},
	  {"userId": "auth0|bob", "role": "Deployer", "accessSource": "team_assignment", "teamId": "team-1", "inherited": false}
	]`
	runtime, fs := newTestRuntime(t, routes)
	org := &mqlEnv0Organization{MqlRuntime: runtime}
	org.Id.Data = testOrgID
	users, err := org.users()
	require.NoError(t, err)
	alice, bob := users[0].(*mqlEnv0User), users[1].(*mqlEnv0User)

	teams, err := alice.teams()
	require.NoError(t, err)
	require.Len(t, teams, 1)
	assert.Equal(t, "team-1", teams[0].(*mqlEnv0Team).Id.Data)
	teams, err = bob.teams()
	require.NoError(t, err)
	assert.Empty(t, teams, "bob is in no team's member list")

	aliceAccess, err := alice.roleAssignments()
	require.NoError(t, err)
	require.Len(t, aliceAccess, 1, "the refused project is skipped, the readable one kept")
	a := aliceAccess[0].(*mqlEnv0UserRoleAssignment)
	assert.Equal(t, "organization_admin", a.AccessSource.Data)
	p, err := a.project()
	require.NoError(t, err)
	assert.Equal(t, "p-child", p.Id.Data)

	bobAccess, err := bob.roleAssignments()
	require.NoError(t, err)
	require.Len(t, bobAccess, 1)
	assert.Equal(t, "Deployer", bobAccess[0].(*mqlEnv0UserRoleAssignment).Role.Data)

	fs.mu.Lock()
	defer fs.mu.Unlock()
	assert.Equal(t, 1, fs.requested["GET /projects/p-child/users"], "each project's list is read once for all users")
}

// Synthetic: the key may read no project's user list (one refuses, one answers
// 404). No target showed this.
func TestUserRoleAssignmentsAllProjectsRefused(t *testing.T) {
	routes := iamRoutes()
	routes["GET /projects/p-child/users"] = "status:403"
	runtime, fs := newTestRuntime(t, routes)
	org := &mqlEnv0Organization{MqlRuntime: runtime}
	org.Id.Data = testOrgID
	users, err := org.users()
	require.NoError(t, err)

	for _, u := range users {
		_, err := u.(*mqlEnv0User).roleAssignments()
		assert.ErrorIs(t, err, llx.ErrForbidden, "unknown access is not no access")
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()
	assert.Equal(t, 1, fs.requested["GET /projects/p-child/users"], "the refusal is remembered, not asked again per user")
}

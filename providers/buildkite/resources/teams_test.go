// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://buildkite.com/docs/apis/rest-api/teams,
// https://buildkite.com/docs/apis/rest-api/teams/members and
// https://buildkite.com/docs/apis/rest-api/teams/pipelines; members shaped by
// the GraphQL schema at https://buildkite.com/docs/apis/graphql-api.
func serveTeams(env *testEnv) {
	env.json("/v2/organizations/acme/teams", `[
	  {"id":"team1","slug":"platform","name":"Platform","privacy":"secret","default":false,"default_member_role":"member"},
	  {"id":"team2","slug":"everyone","name":"Everyone","privacy":"visible","default":true}
	]`)
	env.json("/v2/organizations/acme/teams/team1/members", `[{"user_id":"u1","user_name":"Jane","role":"maintainer","created_at":"2024-01-01T00:00:00Z"}]`)
	env.json("/v2/organizations/acme/teams/team2/members", `[{"user_id":"u1","user_name":"Jane","role":"member"},{"user_id":"u2","user_name":"Max","role":"member"}]`)
	env.json("/v2/organizations/acme/teams/team1/pipelines", `[{"pipeline_id":"849411f9-9e6d-4739-a0d8-e247088e9b52","access_level":"manage_build_and_read"}]`)
	env.json("/v2/organizations/acme/teams/team2/pipelines", `[{"pipeline_id":"849411f9-9e6d-4739-a0d8-e247088e9b52","access_level":"read_only"},{"pipeline_id":"p2","access_level":"build_and_read"}]`)
	env.gql["Members"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"m1","role":"ADMIN","user":{"uuid":"u1","name":"Jane","email":"jane@example.com"},"security":{"twoFactorEnabled":true}}},
	  {"node":{"uuid":"m2","role":"MEMBER","user":{"uuid":"u2","name":"Max","email":"max@example.com"},"security":{"twoFactorEnabled":false}}}
	]}}}}`
}

func TestTeamMembersResolveOrganizationMembers(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	serveTeams(env)
	teams := org.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 2)
	platform := teams.Data[0].(*mqlBuildkiteTeam)
	assert.Equal(t, "secret", platform.Privacy.Data)
	assert.False(t, platform.IsDefault.Data)
	assert.True(t, teams.Data[1].(*mqlBuildkiteTeam).IsDefault.Data)
	// Settings the team list did not return stay null.
	assert.True(t, platform.MembersCanCreatePipelines.IsNull())

	members := platform.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 1)
	tm := members.Data[0].(*mqlBuildkiteTeamMember)
	assert.Equal(t, "maintainer", tm.Role.Data)
	assert.Same(t, platform, tm.GetTeam().Data)
	m := tm.GetMember()
	require.NoError(t, m.Error)
	assert.Equal(t, "jane@example.com", m.Data.Email.Data)

	// The same user on two teams gets two distinct memberships.
	everyone := teams.Data[1].(*mqlBuildkiteTeam)
	em := everyone.GetMembers().Data[0].(*mqlBuildkiteTeamMember)
	assert.Equal(t, "member", em.Role.Data)
	assert.NotSame(t, tm, em)

	// Reverse edge: Jane is on both teams, Max on one.
	jane := m.Data
	janeTeams := jane.GetTeams()
	require.NoError(t, janeTeams.Error)
	assert.Len(t, janeTeams.Data, 2)
	max := org.GetMembers().Data[1].(*mqlBuildkiteOrganizationMember)
	assert.False(t, max.TwoFactorEnabled.Data)
	assert.Len(t, max.GetTeams().Data, 1)
	assert.Equal(t, 1, env.hitCount("/v2/organizations/acme/teams/team1/members"), "each team's members are read once for every member's teams")
}

func TestPipelineTeamsAccessLevels(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	serveTeams(env)
	servePipelines(env)
	p := org.GetPipelines().Data[0].(*mqlBuildkitePipeline)
	access := p.GetTeams()
	require.NoError(t, access.Error)
	require.Len(t, access.Data, 2)
	levels := map[string]string{}
	for _, a := range access.Data {
		pt := a.(*mqlBuildkitePipelineTeam)
		assert.Same(t, p, pt.GetPipeline().Data)
		levels[pt.GetTeam().Data.Slug.Data] = pt.AccessLevel.Data
	}
	assert.Equal(t, map[string]string{"platform": "manage_build_and_read", "everyone": "read_only"}, levels)

	// A second pipeline reuses the index: no team's pipelines are read again.
	var other *mqlBuildkitePipeline
	for _, x := range org.GetPipelines().Data {
		if x.(*mqlBuildkitePipeline).Id.Data == "p2" {
			other = x.(*mqlBuildkitePipeline)
		}
	}
	require.NotNil(t, other)
	otherAccess := other.GetTeams()
	require.NoError(t, otherAccess.Error)
	require.Len(t, otherAccess.Data, 1)
	assert.Equal(t, "build_and_read", otherAccess.Data[0].(*mqlBuildkitePipelineTeam).AccessLevel.Data)
	assert.Equal(t, 1, env.hitCount("/v2/organizations/acme/teams/team2/pipelines"))
}

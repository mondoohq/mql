// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTeamsFromFixture(t *testing.T) {
	org, _ := fixtureOrg(t, orgRoutes())
	teams, err := org.teams()
	require.NoError(t, err)
	require.Len(t, teams, 1)
	team := teams[0].(*mqlTfeTeam)
	assert.Equal(t, "team-creation-test", team.Name.Data)
	assert.Equal(t, "organization", team.Visibility.Data)
	assert.Equal(t, int64(0), team.MemberCount.Data)
	assert.True(t, team.AllowMemberTokenManagement.Data)
	assert.Equal(t, "cb265c8e41bddf3f9926b2cf3d190f0e1627daa4", team.SsoTeamId.Data)

	access := team.OrganizationAccess.Data.(map[string]any)
	assert.Equal(t, true, access["managePolicies"])
	assert.Equal(t, true, access["manageRunTasks"])
	assert.Equal(t, false, access["manageWorkspaces"])
	assert.Equal(t, false, access["manageMembership"], "a permission the response leaves out reads false")

	users, err := team.members()
	require.NoError(t, err)
	assert.Empty(t, users)
}

func TestTeamAccessCanApply(t *testing.T) {
	// Synthetic: the access levels of the team access and project team access documentation.
	for access, want := range map[string]bool{"read": false, "plan": false, "write": true, "admin": true, "": false} {
		assert.Equal(t, want, teamAccessCanApply(access, "apply"), access)
	}
	assert.True(t, teamAccessCanApply("custom", "apply"))
	assert.False(t, teamAccessCanApply("custom", "plan"))
	assert.False(t, teamAccessCanApply("custom", ""))

	for access, want := range map[string]bool{"read": false, "write": true, "maintain": true, "admin": true, "": false} {
		assert.Equal(t, want, teamProjectAccessCanApply(access, ""), access)
	}
	assert.True(t, teamProjectAccessCanApply("custom", "apply"))
	assert.False(t, teamProjectAccessCanApply("custom", "read"))
}

func TestTeamTokensFromFixture(t *testing.T) {
	org, fs := fixtureOrg(t, orgRoutes())

	tokens, err := org.teamTokens()
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	abc := tokens[0].(*mqlTfeTeamToken)
	assert.Equal(t, "Team API token for team ABC", abc.Description.Data)
	assert.Nil(t, abc.LastUsedAt.Data, "a never-used token has a null lastUsedAt")
	require.NotNil(t, abc.ExpiresAt.Data)
	assert.NotContains(t, dumpResource(abc), "FIXTURE-TOKEN-VALUE", "the token value never reaches a field")

	team, err := abc.team()
	require.NoError(t, err)
	require.NotNil(t, team)
	assert.Equal(t, "team-6p5jTwJQXwqZBncC", team.Id.Data)

	// The second token's team is not in the team list the token can read.
	xyz := tokens[1].(*mqlTfeTeamToken)
	require.NotNil(t, xyz.LastUsedAt.Data)
	other, err := xyz.team()
	require.NoError(t, err)
	assert.Nil(t, other)
	assert.True(t, xyz.Team.IsNull())

	// The team's own tokens come from the same organization-wide list.
	own, err := team.tokens()
	require.NoError(t, err)
	require.Len(t, own, 1)
	assert.Equal(t, "at-TLhN8cc6ro6qYDvp", own[0].(*mqlTfeTeamToken).Id.Data)
	assert.Equal(t, 1, fs.count("organizations/hashicorp/team-tokens"), "team tokens are listed once")
	assert.Equal(t, 1, fs.count("organizations/hashicorp/teams"), "teams are listed once for every lookup")
}

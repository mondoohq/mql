// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMembersResource(t *testing.T) {
	org := testOrganization(t)
	members := org.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 2)

	m := members.Data[0].(*mqlSentryMember)
	assert.Equal(t, "sirpenguin@antarcticarocks.com", m.Email.Data)
	assert.Equal(t, "member", m.Role.Data)
	assert.False(t, m.TwoFactorEnabled.Data)
	assert.False(t, m.TwoFactorEnabled.IsNull())
	assert.False(t, m.SsoLinked.Data)

	invite := members.Data[1].(*mqlSentryMember)
	assert.True(t, invite.Pending.Data)
	// A pending invite has no account: two-factor status is unknown.
	assert.True(t, invite.TwoFactorEnabled.IsNull())
	assert.True(t, invite.LastLoginAt.IsNull())
}

func TestTeamsAndProjectsResolveEachOther(t *testing.T) {
	org := testOrganization(t)
	projects := org.GetProjects()
	require.NoError(t, projects.Error)
	require.Len(t, projects.Data, 1)
	p := projects.Data[0].(*mqlSentryProject)
	assert.Equal(t, "prime-mover", p.Slug.Data)
	// The documented project has an empty platform, which reads as null.
	assert.True(t, p.Platform.IsNull())

	teams := p.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	team := teams.Data[0].(*mqlSentryTeam)
	assert.Equal(t, "powerful-abolitionist", team.Slug.Data)
	assert.Equal(t, int64(5), team.MemberCount.Data)

	back := team.GetProjects()
	require.NoError(t, back.Error)
	require.Len(t, back.Data, 1)
	assert.Same(t, p, back.Data[0].(*mqlSentryProject))

	other := org.GetTeams()
	require.NoError(t, other.Error)
	for _, item := range other.Data {
		tm := item.(*mqlSentryTeam)
		if tm.Slug.Data == "ancient-gabelers" {
			list := tm.GetProjects()
			require.NoError(t, list.Error)
			assert.Empty(t, list.Data)
		}
	}
}

func TestTeamMembersResolveOrganizationMembers(t *testing.T) {
	org := testOrganization(t)
	teams := org.GetTeams()
	require.NoError(t, teams.Error)
	var team *mqlSentryTeam
	for _, item := range teams.Data {
		if tm := item.(*mqlSentryTeam); tm.Slug.Data == "powerful-abolitionist" {
			team = tm
		}
	}
	require.NotNil(t, team)

	memberships := team.GetMemberships()
	require.NoError(t, memberships.Error)
	require.Len(t, memberships.Data, 1)
	tm := memberships.Data[0].(*mqlSentryTeamMembership)
	assert.Equal(t, "member", tm.Role.Data)

	m := tm.GetMember()
	require.NoError(t, m.Error)
	assert.Equal(t, "sirpenguin@antarcticarocks.com", m.Data.Email.Data)
	tt := tm.GetTeam()
	require.NoError(t, tt.Error)
	assert.Same(t, team, tt.Data)
}

func TestTeamMembersAndMemberTeams(t *testing.T) {
	org := testOrganization(t)
	teams, err := teamsBySlug(org.MqlRuntime)
	require.NoError(t, err)
	team := teams["powerful-abolitionist"]

	members := team.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 1)
	m := members.Data[0].(*mqlSentryMember)
	assert.Equal(t, "sirpenguin@antarcticarocks.com", m.Email.Data)

	// The documented accepted member is in powerful-abolitionist only
	// (ancient-gabelers answers an empty member list in the test server).
	memberTeams := m.GetTeams()
	require.NoError(t, memberTeams.Error)
	require.Len(t, memberTeams.Data, 1)
	assert.Same(t, team, memberTeams.Data[0])

	// The pending invite is in no team.
	invite := org.GetMembers().Data[1].(*mqlSentryMember)
	none := invite.GetTeams()
	require.NoError(t, none.Error)
	assert.Equal(t, []any{}, none.Data)
}

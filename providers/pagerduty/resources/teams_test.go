// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the documented GET /teams and GET /teams/{id}/members
// examples; the member's user is added to the users list so the reference
// resolves.
func TestTeamsAndMembers(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/users"] = []byte(`{"users":[{"id":"P0XJYI9","html_url":"https://subdomain.pagerduty.com/users/P0XJYI9","name":"Jane Doe","email":"jane@example.com","role":"user"}],"more":false}`)
	r, _ := testRuntime(t, routes)

	teams := r.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	team := teams.Data[0].(*mqlPagerdutyTeam)
	assert.Equal(t, "PQ9K7I8", team.Id.Data)
	assert.Equal(t, "All engineering", team.Description.Data)
	assert.True(t, team.DefaultRole.IsNull())

	parent := team.GetParent()
	require.NoError(t, parent.Error)
	assert.Nil(t, parent.Data)

	members := team.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 1)
	m := members.Data[0].(*mqlPagerdutyTeamMember)
	assert.Equal(t, "manager", m.Role.Data)
	u := m.GetUser()
	require.NoError(t, u.Error)
	require.NotNil(t, u.Data)
	assert.Equal(t, "Jane Doe", u.Data.Name.Data)
}

// Synthetic: a child team in a hierarchy and the same user in two teams; no
// account showed this.
func TestTeamParentAndMemberIds(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/teams"] = []byte(`{"teams":[
		{"id":"PARENT1","name":"Platform","default_role":"observer"},
		{"id":"CHILD01","name":"Platform SRE","parent":{"id":"PARENT1","type":"team_reference"}}
	],"more":false}`)
	routes["/teams/PARENT1/members"] = []byte(`{"members":[{"user":{"id":"PXPGF42"},"role":"manager"}],"more":false}`)
	routes["/teams/CHILD01/members"] = []byte(`{"members":[{"user":{"id":"PXPGF42"},"role":"observer"}],"more":false}`)
	r, _ := testRuntime(t, routes)

	teams := r.GetTeams()
	require.NoError(t, teams.Error)
	parentTeam := teams.Data[0].(*mqlPagerdutyTeam)
	child := teams.Data[1].(*mqlPagerdutyTeam)
	assert.Equal(t, "observer", parentTeam.DefaultRole.Data)

	p := child.GetParent()
	require.NoError(t, p.Error)
	require.NotNil(t, p.Data)
	assert.Equal(t, "PARENT1", p.Data.Id.Data)

	// the same user holds a different role in each team: the membership id
	// carries both, so neither collapses onto the other
	pm := parentTeam.GetMembers()
	cm := child.GetMembers()
	require.NoError(t, pm.Error)
	require.NoError(t, cm.Error)
	assert.Equal(t, "manager", pm.Data[0].(*mqlPagerdutyTeamMember).Role.Data)
	assert.Equal(t, "observer", cm.Data[0].(*mqlPagerdutyTeamMember).Role.Data)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAlertResource(t *testing.T) {
	org := testOrganization(t)
	alerts := org.GetAlerts()
	require.NoError(t, alerts.Error)
	require.Len(t, alerts.Data, 3)

	a := alerts.Data[1].(*mqlSentryAlert)
	assert.Equal(t, "Notify team #example-team", a.Name.Data)
	assert.Equal(t, int64(1440), a.FrequencyMinutes.Data)
	assert.Equal(t, "456789", a.ownerTeamID)
	assert.True(t, a.Environment.IsNull())
	assert.Equal(t, []any{"event_frequency_count"}, a.FilterConditions.Data)
	require.Len(t, a.Actions.Data, 1)
	assert.Equal(t, map[string]any{
		"type":             "email",
		"status":           "active",
		"targetType":       "team",
		"targetIdentifier": "1234567890",
		"integrationId":    nil,
	}, a.Actions.Data[0])

	// Team 456789 is not in the documented team list.
	owner := a.GetOwnerTeam()
	require.NoError(t, owner.Error)
	assert.True(t, owner.IsNull())
}

func TestAlertInitAndOwnerMember(t *testing.T) {
	runtime := testRuntime(t)
	res, err := NewResource(runtime, ResourceSentryAlert, map[string]*llx.RawData{"id": llx.StringData("123")})
	require.NoError(t, err)
	a := res.(*mqlSentryAlert)
	assert.Equal(t, "123456", a.ownerUserID)
	// User 123456 is not a member in the documented member list.
	owner := a.GetOwnerMember()
	require.NoError(t, owner.Error)
	assert.True(t, owner.IsNull())

	// Synthetic: an alert owned by the user of the documented accepted member.
	res, err = NewResource(runtime, ResourceSentryAlert, map[string]*llx.RawData{"id": llx.StringData("456")})
	require.NoError(t, err)
	team := res.(*mqlSentryAlert)
	team.ownerUserID = "280094367316"
	m := team.GetOwnerMember()
	require.NoError(t, m.Error)
	require.False(t, m.IsNull())
	assert.Equal(t, "sirpenguin@antarcticarocks.com", m.Data.Email.Data)

	_, err = NewResource(runtime, ResourceSentryAlert, map[string]*llx.RawData{"id": llx.StringData("1")})
	assert.EqualError(t, err, `sentry.alert with id "1" not found`)
}

func TestAlertProjects(t *testing.T) {
	org := testOrganization(t)
	alerts := org.GetAlerts()
	require.NoError(t, alerts.Error)

	// The documented alerts have no monitors.
	a := alerts.Data[0].(*mqlSentryAlert)
	assert.Equal(t, []any{}, a.MonitorIds.Data)
	none := a.GetProjects()
	require.NoError(t, none.Error)
	assert.Empty(t, none.Data)

	// Synthetic: monitors 11 and 12 belong to project 3, monitor 13 to a
	// project the list does not hold, monitor 14 is unknown.
	b := alerts.Data[1].(*mqlSentryAlert)
	b.MonitorIds = plugin.TValue[[]any]{Data: []any{"11", "12", "13", "14"}, State: plugin.StateIsSet}
	projects := b.GetProjects()
	require.NoError(t, projects.Error)
	require.Len(t, projects.Data, 1)
	assert.Equal(t, "prime-mover", projects.Data[0].(*mqlSentryProject).Slug.Data)
}

func TestProjectAndTeamAlerts(t *testing.T) {
	org := testOrganization(t)
	alerts := org.GetAlerts()
	require.NoError(t, alerts.Error)

	// Synthetic: monitors 11 and 13 feed the second alert; 11 is in project
	// 3, 13 in a project the list does not hold. The third alert is owned by
	// team 100253.
	b := alerts.Data[1].(*mqlSentryAlert)
	b.MonitorIds = plugin.TValue[[]any]{Data: []any{"11", "13"}, State: plugin.StateIsSet}
	c := alerts.Data[2].(*mqlSentryAlert)
	c.ownerTeamID = "100253"

	p := org.GetProjects().Data[0].(*mqlSentryProject)
	got := p.GetAlerts()
	require.NoError(t, got.Error)
	require.Len(t, got.Data, 1)
	assert.Same(t, b, got.Data[0])

	teams, err := teamsBySlug(org.MqlRuntime)
	require.NoError(t, err)
	owned := teams["powerful-abolitionist"].GetAlerts()
	require.NoError(t, owned.Error)
	require.Len(t, owned.Data, 1)
	assert.Same(t, c, owned.Data[0])

	none := teams["ancient-gabelers"].GetAlerts()
	require.NoError(t, none.Error)
	assert.Equal(t, []any{}, none.Data)
}

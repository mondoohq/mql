// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitTargets(t *testing.T) {
	// Synthetic: target types from the documented GET /escalation_policies
	// example, plus full-object types the schema allows.
	users, schedules := splitTargets([]ref{
		{ID: "PEYSGVF", Type: "user_reference"},
		{ID: "PI7DH85", Type: "schedule_reference"},
		{ID: "PUSER02", Type: "user"},
		{ID: "PSCHED2", Type: "schedule"},
		{ID: "PIGNORE", Type: "something_new"},
	})
	assert.Equal(t, []string{"PEYSGVF", "PUSER02"}, users)
	assert.Equal(t, []string{"PI7DH85", "PSCHED2"}, schedules)

	users, schedules = splitTargets(nil)
	assert.Empty(t, users)
	assert.Empty(t, schedules)
}

// Synthetic: from the documented GET /escalation_policies, GET /services and
// GET /schedules examples, with the policy's user target added to the users
// list so it resolves.
func TestEscalationPolicies(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/users"] = []byte(`{"users":[{"id":"PEYSGVF","html_url":"https://subdomain.pagerduty.com/users/PEYSGVF","name":"PagerDuty Admin","email":"admin@example.com","role":"owner"}],"more":false}`)
	r, _ := testRuntime(t, routes)

	policies := r.GetEscalationPolicies()
	require.NoError(t, policies.Error)
	require.Len(t, policies.Data, 1)
	p := policies.Data[0].(*mqlPagerdutyEscalationPolicy)
	assert.Equal(t, "PANZZEQ", p.Id.Data)
	assert.Equal(t, int64(0), p.NumLoops.Data)
	assert.Equal(t, "if_has_services", p.OnCallHandoffNotifications.Data)

	services := p.GetServices()
	require.NoError(t, services.Error)
	require.Len(t, services.Data, 1)
	assert.Equal(t, "PIJ90N7", services.Data[0].(*mqlPagerdutyService).Id.Data)

	rules := p.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 1)
	rule := rules.Data[0].(*mqlPagerdutyEscalationPolicyRule)
	assert.Equal(t, int64(30), rule.EscalationDelayMinutes.Data)

	users := rule.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 1)
	assert.Equal(t, "PagerDuty Admin", users.Data[0].(*mqlPagerdutyUser).Name.Data)

	schedules := rule.GetSchedules()
	require.NoError(t, schedules.Error)
	require.Len(t, schedules.Data, 1)
	assert.Equal(t, "Daily Engineering Rotation", schedules.Data[0].(*mqlPagerdutySchedule).Name.Data)
}

// Synthetic: two policies whose rules share an ID; no account showed this.
// The rule id carries the policy, so neither rule reports the other's values.
func TestEscalationRuleIdsArePerPolicy(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/escalation_policies"] = []byte(`{"escalation_policies":[
		{"id":"PPOL001","name":"A","num_loops":2,"escalation_rules":[{"id":"PRULE01","escalation_delay_in_minutes":5,"targets":[]}]},
		{"id":"PPOL002","name":"B","escalation_rules":[{"id":"PRULE01","escalation_delay_in_minutes":45,"targets":[]}]}
	],"more":false}`)
	r, _ := testRuntime(t, routes)
	policies := r.GetEscalationPolicies()
	require.NoError(t, policies.Error)
	a := policies.Data[0].(*mqlPagerdutyEscalationPolicy)
	b := policies.Data[1].(*mqlPagerdutyEscalationPolicy)
	assert.Equal(t, int64(2), a.NumLoops.Data)
	ra := a.GetRules()
	rb := b.GetRules()
	require.NoError(t, ra.Error)
	require.NoError(t, rb.Error)
	assert.Equal(t, int64(5), ra.Data[0].(*mqlPagerdutyEscalationPolicyRule).EscalationDelayMinutes.Data)
	assert.Equal(t, int64(45), rb.Data[0].(*mqlPagerdutyEscalationPolicyRule).EscalationDelayMinutes.Data)
}

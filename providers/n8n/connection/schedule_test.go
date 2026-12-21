// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWorkflowSchedules(t *testing.T) {
	// Measured: workflows-schedules.json, a local n8n 3.6.8 community edition
	// on 2026-12-21, captured with curl after creating four workflows through
	// the Public API, publishing three, and then editing "expr" without
	// publishing the edit.
	c := fixtureServer(t, map[string]served{"/api/v1/workflows": {200, "workflows-schedules.json"}})
	list, err := c.Workflows(context.Background())
	require.NoError(t, err)
	workflows := map[string]Workflow{}
	for _, w := range list {
		workflows[w.Name] = w
	}
	require.Len(t, workflows, 4)

	nightly := workflows["nightly"]
	assert.Equal(t, "Yy6VOXh9mkMmhZV0", nightly.OwnerProjectID)
	assert.Equal(t, ptrTo("Olive Owner"), nightly.ActiveVersionAuthors)
	assert.Equal(t, ptrTo(true), nightly.RunsOnSchedule)
	rules := map[string][]ScheduleRule{}
	for _, n := range nightly.Nodes {
		rules[n.Name] = n.ScheduleRules
	}
	assert.Equal(t, []ScheduleRule{
		{Unit: "cron", CronExpression: "0 2 * * *"},
		{Unit: "minutes", Interval: ptr(15)},
	}, rules["cron"])
	assert.Equal(t, []ScheduleRule{{Unit: "days", Interval: ptr(1)}}, rules["bare"])
	assert.Equal(t, []ScheduleRule{{Unit: "weeks", Interval: ptr(1), Hour: ptr(9), Weekdays: []int64{1, 5}}}, rules["weekly"])
	assert.Equal(t, []ScheduleRule{{Unit: "hours", Interval: ptr(1)}}, rules["off"])

	// Never published, so its schedule does not run.
	draft := workflows["draft-only"]
	assert.Equal(t, ptrTo(false), draft.RunsOnSchedule)
	assert.Nil(t, draft.ActiveVersionAuthors)
	assert.Equal(t, []ScheduleRule{{Unit: "seconds", Interval: ptr(30)}}, draft.Nodes[0].ScheduleRules)

	// Published, but the only schedule node is disabled.
	assert.Equal(t, ptrTo(false), workflows["all-disabled"].RunsOnSchedule)

	// The edit that removed the schedule is not published, so the schedule in
	// the published version still runs.
	expr := workflows["expr"]
	require.Len(t, expr.Nodes, 1)
	assert.Nil(t, expr.Nodes[0].ScheduleRules)
	assert.Equal(t, ptrTo(true), expr.RunsOnSchedule)
}

func TestPublishedSchedule(t *testing.T) {
	// Synthetic: records without the published version's nodes; n8n 2.44.6
	// and 3.6.8 always sent them.
	schedule := []nodeRecord{{Type: NodeTypeScheduleTrigger}}
	assert.Equal(t, ptrTo(true), publishedSchedule(workflowRecord{ActiveVersionID: ptrTo("v1"), VersionID: "v1", Nodes: schedule}))
	assert.Nil(t, publishedSchedule(workflowRecord{ActiveVersionID: ptrTo("v1"), VersionID: "v2", Nodes: schedule}),
		"the current version does not say what the published one runs")
	assert.Equal(t, ptrTo(false), publishedSchedule(workflowRecord{ActiveVersionID: ptrTo(""), VersionID: "v2", Nodes: schedule}))
}

func TestReadScheduleRules(t *testing.T) {
	// Synthetic: parameters written from the node definitions of n8n 2.0.0
	// (Cron, Interval) and 3.6.8 (Schedule Trigger). n8n 3 no longer ships
	// the Cron and Interval nodes, so they were not measured.
	cases := []struct {
		name     string
		nodeType string
		params   string
		want     []ScheduleRule
	}{
		{"trigger without a rule runs daily", NodeTypeScheduleTrigger, `{}`, []ScheduleRule{{Unit: "days", Interval: ptr(1)}}},
		{"trigger with its rules removed", NodeTypeScheduleTrigger, `{"rule":{"interval":[]}}`, []ScheduleRule{}},
		{"trigger monthly", NodeTypeScheduleTrigger, `{"rule":{"interval":[{"field":"months","monthsInterval":3,"triggerAtDayOfMonth":28,"triggerAtHour":0,"triggerAtMinute":5}]}}`,
			[]ScheduleRule{{Unit: "months", Interval: ptr(3), DayOfMonth: ptr(28), Hour: ptr(0), Minute: ptr(5)}}},
		{"trigger weekly on the default day", NodeTypeScheduleTrigger, `{"rule":{"interval":[{"field":"weeks"}]}}`,
			[]ScheduleRule{{Unit: "weeks", Interval: ptr(1), Weekdays: []int64{0}}}},
		{"an expression day hides the day list", NodeTypeScheduleTrigger, `{"rule":{"interval":[{"field":"weeks","triggerAtDay":[1,"={{ 2 }}"]}]}}`,
			[]ScheduleRule{{Unit: "weeks", Interval: ptr(1)}}},
		{"an expression interval is unknown, not the default", NodeTypeScheduleTrigger, `{"rule":{"interval":[{"field":"minutes","minutesInterval":"={{ $vars.n }}"}]}}`,
			[]ScheduleRule{{Unit: "minutes"}}},
		{"an expression cron is unknown", NodeTypeScheduleTrigger, `{"rule":{"interval":[{"field":"cronExpression","expression":"={{ $vars.cron }}"}]}}`,
			[]ScheduleRule{{Unit: "cron"}}},
		{"an expression unit is unknown", NodeTypeScheduleTrigger, `{"rule":{"interval":[{"field":"={{ $vars.unit }}","hoursInterval":2}]}}`,
			[]ScheduleRule{{}}},
		{"an expression rule is unknown", NodeTypeScheduleTrigger, `{"rule":"={{ $vars.rule }}"}`, nil},
		{"an expression rule list is unknown", NodeTypeScheduleTrigger, `{"rule":{"interval":"={{ $vars.rules }}"}}`, nil},
		{"cron node without times never runs", NodeTypeCron, `{}`, []ScheduleRule{}},
		{"cron node defaults", NodeTypeCron, `{"triggerTimes":{"item":[{}]}}`, []ScheduleRule{{Unit: "days", Interval: ptr(1), Hour: ptr(14), Minute: ptr(0)}}},
		{"cron node modes", NodeTypeCron, `{"triggerTimes":{"item":[{"mode":"everyMinute"},{"mode":"everyHour","minute":7},{"mode":"everyWeek","weekday":"5","hour":3},{"mode":"everyMonth","dayOfMonth":15},{"mode":"everyX","value":10,"unit":"minutes"},{"mode":"custom","cronExpression":" 0 0 * * 1 "}]}}`,
			[]ScheduleRule{
				{Unit: "minutes", Interval: ptr(1)},
				{Unit: "hours", Interval: ptr(1), Minute: ptr(7)},
				{Unit: "weeks", Interval: ptr(1), Hour: ptr(3), Minute: ptr(0), Weekdays: []int64{5}},
				{Unit: "months", Interval: ptr(1), Hour: ptr(14), Minute: ptr(0), DayOfMonth: ptr(15)},
				{Unit: "minutes", Interval: ptr(10)},
				{Unit: "cron", CronExpression: "0 0 * * 1"},
			}},
		{"interval node defaults", NodeTypeInterval, `{}`, []ScheduleRule{{Unit: "seconds", Interval: ptr(1)}}},
		{"interval node", NodeTypeInterval, `{"interval":4,"unit":"hours"}`, []ScheduleRule{{Unit: "hours", Interval: ptr(4)}}},
		{"other node types have no schedule", NodeTypeWebhook, `{"rule":{"interval":[{}]}}`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var params map[string]any
			require.NoError(t, json.Unmarshal([]byte(tc.params), &params))
			assert.Equal(t, tc.want, readScheduleRules(tc.nodeType, params))
		})
	}
}

func TestRunsOnSchedule(t *testing.T) {
	// Synthetic: a schedule node with no rules never starts the workflow, and
	// one whose rules are an expression does.
	assert.False(t, runsOnSchedule([]nodeRecord{{Type: NodeTypeCron}, {Type: NodeTypeWebhook}}))
	assert.True(t, runsOnSchedule([]nodeRecord{{Type: NodeTypeCron, Parameters: map[string]any{"triggerTimes": "={{ $vars.times }}"}}}))
}

func ptrTo[T any](v T) *T { return &v }

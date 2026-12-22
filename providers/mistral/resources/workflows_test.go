// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

func testWorkflow(name string) *mqlMistralWorkflow {
	return &mqlMistralWorkflow{Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet}}
}

func testSchedule(id, workflowName, deploymentName string) *mqlMistralWorkflowSchedule {
	s := &mqlMistralWorkflowSchedule{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	s.workflowName = workflowName
	s.deploymentName = deploymentName
	return s
}

// Synthetic: schedules naming workflows and deployments; no live account was checked.
func TestFindByName(t *testing.T) {
	list := []any{testWorkflow("a"), testWorkflow("b"), llx.StringData("not a workflow")}
	nameOf := func(w *mqlMistralWorkflow) string { return w.Name.Data }

	got, ok := findByName(list, "b", nameOf)
	assert.True(t, ok)
	assert.Equal(t, "b", got.Name.Data)

	_, ok = findByName(list, "missing", nameOf)
	assert.False(t, ok)

	_, ok = findByName([]any{testWorkflow("")}, "", nameOf)
	assert.False(t, ok, "an empty name must not match a resource with an empty name")
}

// Synthetic: schedules split across two workflows and one deployment.
func TestFilterByName(t *testing.T) {
	s1 := testSchedule("s1", "nightly", "prod")
	s2 := testSchedule("s2", "weekly", "")
	s3 := testSchedule("s3", "nightly", "")
	list := []any{s1, s2, s3}

	assert.Equal(t, []any{s1, s3}, filterByName(list, "nightly", scheduleWorkflowName))
	assert.Equal(t, []any{s1}, filterByName(list, "prod", scheduleDeploymentName))
	assert.Empty(t, filterByName(list, "", scheduleDeploymentName),
		"schedules with no deployment must not attach to a deployment with an empty name")
	assert.NotNil(t, filterByName(list, "none", scheduleWorkflowName))
}

// Synthetic: schedules built from intervals and calendars; no live account was
// checked.
func TestScheduleTimetableArgs(t *testing.T) {
	assert.Equal(t, []any{int64(3600)}, intervalSecondsArg(mistralai.WorkflowSchedule{Intervals: []mistralai.ScheduleInterval{{Every: "PT1H"}}}).Value)
	assert.Equal(t, []any{}, intervalSecondsArg(mistralai.WorkflowSchedule{}).Value)
	assert.Nil(t, intervalSecondsArg(mistralai.WorkflowSchedule{Intervals: []mistralai.ScheduleInterval{{Every: "P1M"}}}).Value)

	comment := "office hours"
	calendars := calendarArgs([]mistralai.ScheduleCalendar{{
		Hour:      []mistralai.ScheduleRange{{Start: 9, End: 17, Step: 2}},
		DayOfWeek: []mistralai.ScheduleRange{{Start: 1, End: 5}},
		Comment:   &comment,
	}}).Value.([]any)
	if assert.Len(t, calendars, 1) {
		entry := calendars[0].(map[string]any)
		assert.Equal(t, []any{map[string]any{"start": int64(9), "end": int64(17), "step": int64(2)}}, entry["hour"])
		assert.Equal(t, []any{map[string]any{"start": int64(1), "end": int64(5), "step": int64(0)}}, entry["dayOfWeek"])
		assert.Equal(t, []any{}, entry["year"])
		assert.Equal(t, "office hours", entry["comment"])
	}
}

// Synthetic: a schedule whose upcoming runs the API did not report is not the
// same as one that will never run again.
func TestExecutionTimesArg(t *testing.T) {
	assert.Nil(t, executionTimesArg(nil).Value)
	assert.Equal(t, []any{}, executionTimesArg([]mistralai.ScheduleExecution{}).Value)
	at := time.Date(2026, 2, 1, 2, 0, 0, 0, time.UTC)
	assert.Equal(t, []any{&at}, executionTimesArg([]mistralai.ScheduleExecution{{ScheduledAt: &at}, {}}).Value)
}

// Synthetic: an execution that continued as a new run keeps its execution id,
// so the two runs need different keys.
func TestWorkflowRunArgs(t *testing.T) {
	first, second := "run-1", "run-2"
	a := workflowRunArgs(mistralai.WorkflowRun{ExecutionID: "ex-1", RunID: &first})
	b := workflowRunArgs(mistralai.WorkflowRun{ExecutionID: "ex-1", RunID: &second})
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	assert.Equal(t, "ex-1", b["id"].Value)
	assert.Nil(t, a["triggeredById"].Value)
	assert.Nil(t, a["endedAt"].Value)
}

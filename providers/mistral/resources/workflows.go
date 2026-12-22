// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
	"go.mondoo.com/mql/types"
)

// mqlMistralWorkflowScheduleInternal carries the names a schedule uses to
// refer to its workflow and deployment.
type mqlMistralWorkflowScheduleInternal struct {
	workflowName   string
	deploymentName string
}

func (r *mqlMistral) workflows() ([]any, error) {
	workflows, err := mistralConn(r.MqlRuntime).Client().ListWorkflows(context.Background())
	if err != nil {
		return refusedList(err)
	}

	res := make([]any, 0, len(workflows))
	for _, w := range workflows {
		mqlWorkflow, err := CreateResource(r.MqlRuntime, "mistral.workflow", map[string]*llx.RawData{
			"__id":            llx.StringData(w.ID),
			"id":              llx.StringData(w.ID),
			"name":            llx.StringData(w.Name),
			"displayName":     llx.StringData(w.DisplayName),
			"description":     llx.StringDataPtr(w.Description),
			"archived":        llx.BoolData(w.Archived),
			"tags":            llx.ArrayData(stringsToAny(w.Tags), types.String),
			"sharedNamespace": llx.StringDataPtr(w.SharedNamespace()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlWorkflow)
	}
	return res, nil
}

func (r *mqlMistral) workflowDeployments() ([]any, error) {
	deployments, err := mistralConn(r.MqlRuntime).Client().ListWorkflowDeployments(context.Background())
	if err != nil {
		return refusedList(err)
	}

	res := make([]any, 0, len(deployments))
	for _, d := range deployments {
		managed := d.ManagedService()
		mqlDeployment, err := CreateResource(r.MqlRuntime, "mistral.workflow.deployment", map[string]*llx.RawData{
			"__id":              llx.StringData(d.ID),
			"id":                llx.StringData(d.ID),
			"name":              llx.StringData(d.Name),
			"isActive":          llx.BoolData(d.IsActive),
			"isHardened":        llx.BoolData(d.IsHardened),
			"ownerId":           llx.StringDataPtr(d.Owner),
			"workerCount":       llx.IntData(d.WorkerCount),
			"activeWorkerCount": llx.IntData(d.ActiveWorkerCount),
			"locations":         llx.ArrayData(stringsToAny(d.Locations), types.String),
			"createdAt":         llx.TimeDataPtr(d.CreatedAt),
			"lastHeartbeatAt":   llx.TimeDataPtr(d.LastHeartbeat),

			"managedCreatedBy":           llx.StringDataPtr(managed.CreatedBy),
			"managedUpdatedBy":           llx.StringDataPtr(managed.UpdatedBy),
			"managedDeployedBy":          llx.StringDataPtr(managed.DeployedBy),
			"managedDeployedAt":          llx.TimeDataPtr(managed.DeployedAt),
			"managedRuntimeCredentialId": llx.StringDataPtr(managed.RuntimeCredentialID),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDeployment)
	}
	return res, nil
}

func (r *mqlMistral) workflowSchedules() ([]any, error) {
	schedules, err := mistralConn(r.MqlRuntime).Client().ListWorkflowSchedules(context.Background())
	if err != nil {
		return refusedList(err)
	}

	res := make([]any, 0, len(schedules))
	for _, s := range schedules {
		recent, err := newScheduleExecutions(r.MqlRuntime, s)
		if err != nil {
			return nil, err
		}
		mqlSchedule, err := CreateResource(r.MqlRuntime, "mistral.workflow.schedule", map[string]*llx.RawData{
			"__id":                llx.StringData(s.ScheduleID),
			"id":                  llx.StringData(s.ScheduleID),
			"paused":              llx.BoolData(s.Paused),
			"cronExpressions":     llx.ArrayData(stringsToAny(s.CronExpressions), types.String),
			"timeZone":            llx.StringDataPtr(s.TimeZoneName),
			"startAt":             llx.TimeDataPtr(s.StartAt),
			"endAt":               llx.TimeDataPtr(s.EndAt),
			"remainingExecutions": llx.IntDataPtr(s.RemainingExecutions),
			"creatorId":           llx.StringDataPtr(s.UserID),
			"note":                llx.StringDataPtr(s.Note),
			"intervalSeconds":     intervalSecondsArg(s),
			"calendars":           calendarArgs(s.Calendars),
			"skippedCalendars":    calendarArgs(s.Skip),
			"upcomingRunsAt":      executionTimesArg(s.FutureExecutions),
			"recentExecutions":    recent,
		})
		if err != nil {
			return nil, err
		}
		schedule := mqlSchedule.(*mqlMistralWorkflowSchedule)
		schedule.workflowName = s.WorkflowName
		if s.DeploymentName != nil {
			schedule.deploymentName = *s.DeploymentName
		}
		res = append(res, schedule)
	}
	return res, nil
}

// intervalSecondsArg is null when an interval cannot be read, so a schedule
// never looks as if it had fewer intervals than it does.
func intervalSecondsArg(s mistralai.WorkflowSchedule) *llx.RawData {
	secs, ok := s.IntervalSeconds()
	if !ok {
		return llx.NilData
	}
	res := make([]any, len(secs))
	for i, n := range secs {
		res[i] = n
	}
	return llx.ArrayData(res, types.Int)
}

func calendarArgs(calendars []mistralai.ScheduleCalendar) *llx.RawData {
	ranges := func(in []mistralai.ScheduleRange) []any {
		out := make([]any, 0, len(in))
		for _, r := range in {
			out = append(out, map[string]any{"start": r.Start, "end": r.End, "step": r.Step})
		}
		return out
	}
	res := make([]any, 0, len(calendars))
	for _, c := range calendars {
		entry := map[string]any{
			"second":     ranges(c.Second),
			"minute":     ranges(c.Minute),
			"hour":       ranges(c.Hour),
			"dayOfMonth": ranges(c.DayOfMonth),
			"month":      ranges(c.Month),
			"year":       ranges(c.Year),
			"dayOfWeek":  ranges(c.DayOfWeek),
		}
		if c.Comment != nil {
			entry["comment"] = *c.Comment
		}
		res = append(res, entry)
	}
	return llx.ArrayData(res, types.Dict)
}

// executionTimesArg lists when a schedule starts its next runs. The list is
// null when the API did not report it.
func executionTimesArg(executions []mistralai.ScheduleExecution) *llx.RawData {
	if executions == nil {
		return llx.NilData
	}
	res := make([]any, 0, len(executions))
	for _, e := range executions {
		if e.ScheduledAt != nil {
			res = append(res, e.ScheduledAt)
		}
	}
	return llx.ArrayData(res, types.Time)
}

// newScheduleExecutions builds the runs a schedule last started. The list is
// null when the API did not report it.
func newScheduleExecutions(runtime *plugin.Runtime, s mistralai.WorkflowSchedule) (*llx.RawData, error) {
	if s.RecentExecutions == nil {
		return llx.NilData, nil
	}
	res := make([]any, 0, len(s.RecentExecutions))
	for _, e := range s.RecentExecutions {
		execution, err := CreateResource(runtime, "mistral.workflow.schedule.execution", map[string]*llx.RawData{
			"__id":        llx.StringData(s.ScheduleID + "/" + e.ExecutionID),
			"id":          llx.StringData(e.ExecutionID),
			"scheduledAt": llx.TimeDataPtr(e.ScheduledAt),
			"startedAt":   llx.TimeDataPtr(e.StartedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, execution)
	}
	return llx.ArrayData(res, types.Resource("mistral.workflow.schedule.execution")), nil
}

// mqlMistralWorkflowRunInternal carries the name a run uses to refer to its
// deployment.
type mqlMistralWorkflowRunInternal struct {
	deploymentName string
}

func (r *mqlMistralWorkflow) runs() ([]any, error) {
	runs, err := mistralConn(r.MqlRuntime).Client().ListWorkflowRuns(context.Background(), r.Id.Data)
	if err != nil {
		return nil, refusal(err)
	}
	res := make([]any, 0, len(runs))
	for _, run := range runs {
		mqlRun, err := CreateResource(r.MqlRuntime, "mistral.workflow.run", workflowRunArgs(run))
		if err != nil {
			return nil, err
		}
		if run.DeploymentName != nil {
			mqlRun.(*mqlMistralWorkflowRun).deploymentName = *run.DeploymentName
		}
		res = append(res, mqlRun)
	}
	return res, nil
}

// workflowRunArgs maps a run onto resource arguments. A workflow that continues
// as new keeps its execution id across runs, so the run id is part of the key.
func workflowRunArgs(run mistralai.WorkflowRun) map[string]*llx.RawData {
	key := run.ExecutionID
	if run.RunID != nil {
		key += "/" + *run.RunID
	}
	return map[string]*llx.RawData{
		"__id":          llx.StringData(key),
		"id":            llx.StringData(run.ExecutionID),
		"runId":         llx.StringDataPtr(run.RunID),
		"triggeredById": llx.StringDataPtr(run.UserID),
		"status":        llx.StringDataPtr(run.Status),
		"startedAt":     llx.TimeDataPtr(run.StartTime),
		"endedAt":       llx.TimeDataPtr(run.EndTime),
	}
}

func (r *mqlMistralWorkflowRun) id() (string, error) {
	return r.__id, nil
}

func (r *mqlMistralWorkflowScheduleExecution) id() (string, error) {
	return r.__id, nil
}

func (r *mqlMistralWorkflow) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlMistralWorkflowDeployment) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlMistralWorkflowSchedule) id() (string, error) {
	return r.Id.Data, nil
}

// findByName returns the first resource in list whose name is name, or nil.
func findByName[T any](list []any, name string, nameOf func(T) string) (T, bool) {
	var zero T
	if name == "" {
		return zero, false
	}
	for _, x := range list {
		if v, ok := x.(T); ok && nameOf(v) == name {
			return v, true
		}
	}
	return zero, false
}

// filterByName returns the resources in list for which nameOf returns name.
func filterByName[T any](list []any, name string, nameOf func(T) string) []any {
	res := []any{}
	if name == "" {
		return res
	}
	for _, x := range list {
		if v, ok := x.(T); ok && nameOf(v) == name {
			res = append(res, x)
		}
	}
	return res
}

func scheduleWorkflowName(s *mqlMistralWorkflowSchedule) string   { return s.workflowName }
func scheduleDeploymentName(s *mqlMistralWorkflowSchedule) string { return s.deploymentName }

func (r *mqlMistralWorkflowSchedule) workflow() (*mqlMistralWorkflow, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetWorkflows()
	if list.Error != nil {
		return nil, list.Error
	}
	w, ok := findByName(list.Data, r.workflowName, func(w *mqlMistralWorkflow) string { return w.Name.Data })
	if !ok {
		r.Workflow.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return w, nil
}

func (r *mqlMistralWorkflowSchedule) deployment() (*mqlMistralWorkflowDeployment, error) {
	return listedDeployment(r.MqlRuntime, r.deploymentName, &r.Deployment)
}

func (r *mqlMistralWorkflowRun) deployment() (*mqlMistralWorkflowDeployment, error) {
	return listedDeployment(r.MqlRuntime, r.deploymentName, &r.Deployment)
}

// listedDeployment resolves a deployment name against the workspace's
// deployment list into field.
func listedDeployment(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlMistralWorkflowDeployment]) (*mqlMistralWorkflowDeployment, error) {
	if name == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := rootResource(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetWorkflowDeployments()
	if list.Error != nil {
		return nil, list.Error
	}
	d, ok := findByName(list.Data, name, func(d *mqlMistralWorkflowDeployment) string { return d.Name.Data })
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d, nil
}

func (r *mqlMistralWorkflow) schedules() ([]any, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetWorkflowSchedules()
	if list.Error != nil {
		return nil, list.Error
	}
	return filterByName(list.Data, r.Name.Data, scheduleWorkflowName), nil
}

func (r *mqlMistralWorkflowDeployment) schedules() ([]any, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetWorkflowSchedules()
	if list.Error != nil {
		return nil, list.Error
	}
	return filterByName(list.Data, r.Name.Data, scheduleDeploymentName), nil
}

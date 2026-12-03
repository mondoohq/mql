// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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
	if r.deploymentName == "" {
		r.Deployment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetWorkflowDeployments()
	if list.Error != nil {
		return nil, list.Error
	}
	d, ok := findByName(list.Data, r.deploymentName, func(d *mqlMistralWorkflowDeployment) string { return d.Name.Data })
	if !ok {
		r.Deployment.State = plugin.StateIsSet | plugin.StateIsNull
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

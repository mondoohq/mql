// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/sentry/connection"
	"go.mondoo.com/mql/types"
)

type mqlSentryAlertInternal struct {
	ownerTeamID string
	ownerUserID string
}

// monitorProjects maps each monitor id to the id of its project. The list is
// read once per organization; a failed read is not kept, so the next call
// asks again.
func (r *mqlSentryOrganization) monitorProjects() (map[string]string, error) {
	r.monitorsLock.Lock()
	defer r.monitorsLock.Unlock()
	if r.monitorsFetched {
		return r.monitorProjectID, nil
	}
	conn := sentryConnection(r.MqlRuntime)
	list, err := conn.Client().Detectors(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	r.monitorProjectID = make(map[string]string, len(list))
	for _, d := range list {
		if d.ID != "" && d.ProjectID != "" {
			r.monitorProjectID[string(d.ID)] = string(d.ProjectID)
		}
	}
	r.monitorsFetched = true
	return r.monitorProjectID, nil
}

func (r *mqlSentryOrganization) alerts() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	list, err := conn.Client().Alerts(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, a := range list {
		res, err := CreateResource(r.MqlRuntime, ResourceSentryAlert, alertArgs(a))
		if err != nil {
			return nil, err
		}
		alert := res.(*mqlSentryAlert)
		alert.ownerTeamID = a.OwnerTeamID()
		alert.ownerUserID = a.OwnerUserID()
		out = append(out, alert)
	}
	return out, nil
}

// alertArgs maps an alert to the resource's fields. Each action keeps its
// type, target and status; the free-form action data is left out.
func alertArgs(a connection.Alert) map[string]*llx.RawData {
	actions := []any{}
	for _, act := range a.Actions() {
		entry := map[string]any{
			"type":             act.Type,
			"status":           nilIfEmpty(act.Status),
			"targetType":       nil,
			"targetIdentifier": nilIfEmpty(string(act.Config.TargetIdentifier)),
			"integrationId":    nilIfEmpty(string(act.IntegrationID)),
		}
		if act.Config.TargetType != nil {
			entry["targetType"] = *act.Config.TargetType
		}
		actions = append(actions, entry)
	}
	logicType := ""
	if a.Triggers != nil {
		logicType = a.Triggers.LogicType
	}
	return map[string]*llx.RawData{
		"id":                llx.StringData(string(a.ID)),
		"name":              optString(a.Name),
		"type":              optString(a.Type),
		"enabled":           llx.BoolDataPtr(a.Enabled),
		"environment":       optString(a.EnvironmentName()),
		"frequencyMinutes":  llx.IntDataPtr(a.Config.Frequency),
		"triggerLogicType":  optString(logicType),
		"triggerConditions": stringList(a.TriggerConditions()),
		"filterConditions":  stringList(a.FilterConditions()),
		"monitorIds":        stringList(a.MonitorIDs()),
		"actions":           llx.ArrayData(actions, types.Dict),
		"createdAt":         llx.TimeDataPtr(a.DateCreated),
		"updatedAt":         llx.TimeDataPtr(a.DateUpdated),
		"lastTriggeredAt":   llx.TimeDataPtr(a.LastTriggered),
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (r *mqlSentryAlert) id() (string, error) {
	return "sentry.alert/" + r.Id.Data, nil
}

func initSentryAlert(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return lookupInit(args, "sentry.alert",
		by("id", func() (map[string]*mqlSentryAlert, error) {
			return listIndex(runtime, "alerts/id", (*mqlSentryOrganization).GetAlerts, func(a *mqlSentryAlert) string { return a.Id.Data })
		}),
	)
}

// ownerMember resolves a user:<id> owner to the organization member with
// that user account, through the cached member list.
func (r *mqlSentryAlert) ownerMember() (*mqlSentryMember, error) {
	if r.ownerUserID == "" {
		r.OwnerMember.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	members, err := membersByUserID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if m, ok := members[r.ownerUserID]; ok {
		return m, nil
	}
	r.OwnerMember.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// projectIDs lists the ids of the projects of the monitors that feed the
// alert, once each, in monitor order.
func (r *mqlSentryAlert) projectIDs(monitors map[string]string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, item := range r.MonitorIds.Data {
		id, _ := item.(string)
		pid, ok := monitors[id]
		if !ok || seen[pid] {
			continue
		}
		seen[pid] = true
		out = append(out, pid)
	}
	return out
}

// projects lists the projects of the monitors that feed the alert, through
// the organization's cached monitor and project lists.
func (r *mqlSentryAlert) projects() ([]any, error) {
	out := []any{}
	if len(r.MonitorIds.Data) == 0 {
		return out, nil
	}
	org, err := organization(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	monitors, err := org.monitorProjects()
	if err != nil {
		return nil, err
	}
	projects, err := projectsByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, pid := range r.projectIDs(monitors) {
		if p, ok := projects[pid]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// alertsByProject groups the organization's alerts by the ids of the
// projects their monitors watch, built once per organization.
func alertsByProject(runtime *plugin.Runtime) (map[string][]any, error) {
	org, err := organization(runtime)
	if err != nil {
		return nil, err
	}
	return cachedIndex(org, "alerts/project", func() (map[string][]any, error) {
		list := org.GetAlerts()
		if list.Error != nil {
			return nil, list.Error
		}
		monitors, err := org.monitorProjects()
		if err != nil {
			return nil, err
		}
		return groupBy(list.Data, func(a *mqlSentryAlert) []string { return a.projectIDs(monitors) }), nil
	})
}

// alerts lists the alerts whose monitors watch the project.
func (r *mqlSentryProject) alerts() ([]any, error) {
	idx, err := alertsByProject(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return nonNil(idx[r.Id.Data]), nil
}

// alerts lists the alerts the team owns.
func (r *mqlSentryTeam) alerts() ([]any, error) {
	org, err := organization(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(org, "alerts/ownerTeam", func() (map[string][]any, error) {
		list := org.GetAlerts()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, func(a *mqlSentryAlert) []string {
			if a.ownerTeamID == "" {
				return nil
			}
			return []string{a.ownerTeamID}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return nonNil(idx[r.Id.Data]), nil
}

// nonNil turns a missing group into an empty list.
func nonNil(list []any) []any {
	if list == nil {
		return []any{}
	}
	return list
}

func (r *mqlSentryAlert) ownerTeam() (*mqlSentryTeam, error) {
	if r.ownerTeamID == "" {
		r.OwnerTeam.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	teams, err := teamsByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if t, ok := teams[r.ownerTeamID]; ok {
		return t, nil
	}
	r.OwnerTeam.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

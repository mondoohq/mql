// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

const escalationPolicyPageSize = int64(100)

// escalationPolicyLister is the part of OnCallApi the walk needs.
type escalationPolicyLister interface {
	ListOnCallEscalationPolicies(ctx context.Context, o ...datadogV2.ListOnCallEscalationPoliciesOptionalParameters) (datadogV2.EscalationPolicies, *http.Response, error)
}

// listEscalationPolicies walks every page of escalation policies together
// with their steps. Steps arrive only as included records, which the SDK's
// own paginated helper drops, so the walk collects them page by page.
func listEscalationPolicies(ctx context.Context, api escalationPolicyLister) ([]datadogV2.EscalationPolicyListItem, map[string]datadogV2.EscalationPolicyStep, *http.Response, error) {
	steps := map[string]datadogV2.EscalationPolicyStep{}
	items, httpResp, err := walkPagedList("on-call escalation policies", escalationPolicyPageSize,
		func(p datadogV2.EscalationPolicyListItem) string { return p.Id },
		func(page int64) ([]datadogV2.EscalationPolicyListItem, int64, *http.Response, error) {
			resp, httpResp, err := api.ListOnCallEscalationPolicies(ctx,
				*datadogV2.NewListOnCallEscalationPoliciesOptionalParameters().
					WithPageNumber(page).
					WithPageSize(escalationPolicyPageSize).
					WithInclude("steps"))
			if err != nil {
				return nil, 0, httpResp, err
			}
			for _, inc := range resp.Included {
				if s := inc.EscalationPolicyStep; s != nil && s.GetId() != "" {
					steps[s.GetId()] = *s
				}
			}
			var total int64
			if meta, ok := resp.GetMetaOk(); ok && meta != nil {
				if p, ok := meta.GetPageOk(); ok && p != nil {
					total = p.GetTotal()
				}
			}
			return resp.Data, total, httpResp, nil
		})
	return items, steps, httpResp, err
}

func escalationPolicyArgs(p datadogV2.EscalationPolicyListItem) map[string]*llx.RawData {
	attrs := p.GetAttributes()
	return map[string]*llx.RawData{
		"id":                     llx.StringData(p.Id),
		"name":                   llx.StringData(attrs.Name),
		"retries":                llx.IntDataPtr(attrs.Retries),
		"resolvePageOnPolicyEnd": llx.BoolDataPtr(attrs.ResolvePageOnPolicyEnd),
		"tags":                   llx.ArrayData(toAnyStrings(attrs.Tags), types.String),
	}
}

// escalationPolicyRefs reads the policy's ordered step IDs and its team IDs.
func escalationPolicyRefs(p datadogV2.EscalationPolicyListItem) (stepIds, teamIds []string) {
	rels, ok := p.GetRelationshipsOk()
	if !ok || rels == nil {
		return nil, nil
	}
	for _, s := range rels.Steps.Data {
		if s.Id != "" {
			stepIds = append(stepIds, s.Id)
		}
	}
	if rels.Teams != nil {
		for _, t := range rels.Teams.Data {
			if t.Id != "" {
				teamIds = append(teamIds, t.Id)
			}
		}
	}
	return stepIds, teamIds
}

// escalationStepTargets splits a step's targets by kind. Configured schedule
// targets name a schedule the same way schedule targets do, so both land in
// scheduleIds.
func escalationStepTargets(s datadogV2.EscalationPolicyStep) (userIds, teamIds, scheduleIds []string) {
	rels, ok := s.GetRelationshipsOk()
	if !ok || rels == nil || rels.Targets == nil {
		return nil, nil, nil
	}
	for _, t := range rels.Targets.Data {
		switch {
		case t.UserTarget != nil:
			userIds = append(userIds, t.UserTarget.Id)
		case t.TeamTarget != nil:
			teamIds = append(teamIds, t.TeamTarget.Id)
		case t.ScheduleTarget != nil:
			scheduleIds = append(scheduleIds, t.ScheduleTarget.Id)
		case t.ConfiguredScheduleTarget != nil:
			scheduleIds = append(scheduleIds, t.ConfiguredScheduleTarget.Id)
		}
	}
	return userIds, teamIds, scheduleIds
}

func escalationStepArgs(s datadogV2.EscalationPolicyStep, scheduleIds []string) map[string]*llx.RawData {
	var assignment *string
	var escalateAfter *int64
	if attrs, ok := s.GetAttributesOk(); ok && attrs != nil {
		if attrs.Assignment != nil {
			v := string(*attrs.Assignment)
			assignment = &v
		}
		escalateAfter = attrs.EscalateAfterSeconds
	}
	return map[string]*llx.RawData{
		"id":                   llx.StringData(s.GetId()),
		"escalateAfterSeconds": llx.IntDataPtr(escalateAfter),
		"assignment":           llx.StringDataPtr(assignment),
		"scheduleIds":          llx.ArrayData(toAnyStrings(scheduleIds), types.String),
	}
}

func (r *mqlDatadog) onCallEscalationPolicies() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewOnCallApi(conn.ApiClient())

	policies, steps, httpResp, err := listEscalationPolicies(conn.AuthCtx(), api)
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	all := make([]any, 0, len(policies))
	for _, p := range policies {
		stepIds, teamIds := escalationPolicyRefs(p)
		stepResources := make([]any, 0, len(stepIds))
		for _, id := range stepIds {
			s, ok := steps[id]
			if !ok {
				log.Debug().Str("policy", p.Id).Str("step", id).Msg("datadog> escalation step was not included in the response")
				continue
			}
			userIds, stepTeamIds, scheduleIds := escalationStepTargets(s)
			res, err := CreateResource(r.MqlRuntime, "datadog.onCallEscalationPolicy.step", escalationStepArgs(s, scheduleIds))
			if err != nil {
				return nil, err
			}
			step := res.(*mqlDatadogOnCallEscalationPolicyStep)
			step.cacheUserIds, step.cacheTeamIds = userIds, stepTeamIds
			stepResources = append(stepResources, step)
		}

		args := escalationPolicyArgs(p)
		args["steps"] = llx.ArrayData(stepResources, types.Resource("datadog.onCallEscalationPolicy.step"))
		res, err := CreateResource(r.MqlRuntime, "datadog.onCallEscalationPolicy", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogOnCallEscalationPolicy).cacheTeamIds = teamIds
		all = append(all, res)
	}
	return all, nil
}

type mqlDatadogOnCallEscalationPolicyInternal struct {
	cacheTeamIds []string
}

func (r *mqlDatadogOnCallEscalationPolicy) id() (string, error) {
	return "datadog.onCallEscalationPolicy/" + r.Id.Data, nil
}

func (r *mqlDatadogOnCallEscalationPolicy) teams() ([]any, error) {
	return resolveTeams(r.MqlRuntime, r.cacheTeamIds)
}

type mqlDatadogOnCallEscalationPolicyStepInternal struct {
	cacheUserIds []string
	cacheTeamIds []string
}

func (r *mqlDatadogOnCallEscalationPolicyStep) id() (string, error) {
	return "datadog.onCallEscalationPolicy.step/" + r.Id.Data, nil
}

func (r *mqlDatadogOnCallEscalationPolicyStep) teams() ([]any, error) {
	return resolveTeams(r.MqlRuntime, r.cacheTeamIds)
}

func (r *mqlDatadogOnCallEscalationPolicyStep) users() ([]any, error) {
	out := make([]any, 0, len(r.cacheUserIds))
	for _, id := range r.cacheUserIds {
		var field plugin.TValue[*mqlDatadogUser]
		u, err := resolveUserRef(r.MqlRuntime, id, &field)
		if err != nil {
			return nil, err
		}
		if u != nil {
			out = append(out, u)
		}
	}
	return out, nil
}

// resolveTeams turns team IDs into teams from the cached team list, skipping
// IDs that no longer name a team.
func resolveTeams(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	root, err := datadogRoot(runtime)
	if err != nil {
		return nil, err
	}
	teams, err := root.fetchTeams()
	if err != nil {
		return nil, err
	}
	byId := make(map[string]datadogV2.Team, len(teams))
	for _, t := range teams {
		byId[t.GetId()] = t
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		t, ok := byId[id]
		if !ok {
			log.Debug().Str("team", id).Msg("datadog> referenced team is not in the organization")
			continue
		}
		res, err := CreateResource(runtime, "datadog.team", teamArgs(t))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

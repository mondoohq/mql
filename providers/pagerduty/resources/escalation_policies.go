// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

// escalationPolicyRecord is an escalation policy as GET /escalation_policies
// returns it.
type escalationPolicyRecord struct {
	ID                         string       `json:"id"`
	Name                       string       `json:"name"`
	Description                *string      `json:"description"`
	HTMLURL                    string       `json:"html_url"`
	NumLoops                   int64        `json:"num_loops"`
	OnCallHandoffNotifications *string      `json:"on_call_handoff_notifications"`
	EscalationRules            []ruleRecord `json:"escalation_rules"`
	Services                   []ref        `json:"services"`
	Teams                      []ref        `json:"teams"`
}

type ruleRecord struct {
	ID                       string `json:"id"`
	EscalationDelayInMinutes int64  `json:"escalation_delay_in_minutes"`
	Targets                  []ref  `json:"targets"`
}

type mqlPagerdutyEscalationPolicyInternal struct {
	ruleRecords []ruleRecord
	serviceIDs  []string
	teamIDs     []string
}

type mqlPagerdutyEscalationPolicyRuleInternal struct {
	userIDs     []string
	scheduleIDs []string
}

// splitTargets sorts rule targets into user and schedule ids. A target can be
// a user or a schedule, as a reference or a full object.
func splitTargets(targets []ref) (userIDs []string, scheduleIDs []string) {
	for _, t := range targets {
		switch t.Type {
		case "user", "user_reference":
			userIDs = append(userIDs, t.ID)
		case "schedule", "schedule_reference":
			scheduleIDs = append(scheduleIDs, t.ID)
		}
	}
	return userIDs, scheduleIDs
}

func (r *mqlPagerduty) escalationPolicies() ([]any, error) {
	recs, err := connection.ListAll[escalationPolicyRecord](context.Background(), client(r.MqlRuntime),
		"/escalation_policies", "escalation_policies", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		created, err := CreateResource(r.MqlRuntime, "pagerduty.escalationPolicy", map[string]*llx.RawData{
			"__id":                       llx.StringData(rec.ID),
			"id":                         llx.StringData(rec.ID),
			"name":                       llx.StringData(rec.Name),
			"description":                llx.StringDataPtr(rec.Description),
			"htmlUrl":                    llx.StringData(rec.HTMLURL),
			"numLoops":                   llx.IntData(rec.NumLoops),
			"onCallHandoffNotifications": llx.StringDataPtr(rec.OnCallHandoffNotifications),
		})
		if err != nil {
			return nil, err
		}
		p := created.(*mqlPagerdutyEscalationPolicy)
		p.ruleRecords = rec.EscalationRules
		p.serviceIDs = refIDs(rec.Services)
		p.teamIDs = refIDs(rec.Teams)
		res = append(res, p)
	}
	return res, nil
}

func (p *mqlPagerdutyEscalationPolicy) rules() ([]any, error) {
	res := make([]any, 0, len(p.ruleRecords))
	for _, rule := range p.ruleRecords {
		created, err := CreateResource(p.MqlRuntime, "pagerduty.escalationPolicy.rule", map[string]*llx.RawData{
			"__id":                   llx.StringData(p.Id.Data + "/" + rule.ID),
			"id":                     llx.StringData(rule.ID),
			"escalationDelayMinutes": llx.IntData(rule.EscalationDelayInMinutes),
		})
		if err != nil {
			return nil, err
		}
		r := created.(*mqlPagerdutyEscalationPolicyRule)
		r.userIDs, r.scheduleIDs = splitTargets(rule.Targets)
		res = append(res, r)
	}
	return res, nil
}

func (p *mqlPagerdutyEscalationPolicy) services() ([]any, error) {
	return servicesByID(p.MqlRuntime, p.serviceIDs)
}

func (p *mqlPagerdutyEscalationPolicy) teams() ([]any, error) {
	return teamsByID(p.MqlRuntime, p.teamIDs)
}

func (r *mqlPagerdutyEscalationPolicyRule) users() ([]any, error) {
	return usersByID(r.MqlRuntime, r.userIDs)
}

func (r *mqlPagerdutyEscalationPolicyRule) schedules() ([]any, error) {
	return schedulesByID(r.MqlRuntime, r.scheduleIDs)
}

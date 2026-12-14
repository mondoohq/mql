// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/openai/openai-go/v4"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// openai.healthAlertRule

type mqlOpenaiHealthAlertRuleInternal struct {
	cacheModelIDs   []string
	cacheProjectIDs []string
}

// healthAlertRuleArgs maps a health alert rule onto resource arguments. The
// condition is a discriminated union, so each condition field that belongs to
// another condition type is null: a 0 or "" there would claim a setting the
// rule does not have.
func healthAlertRuleArgs(rule openai.HealthAlertRule) map[string]*llx.RawData {
	c := rule.Condition
	f := rule.Filters
	email := rule.Notifications.Email
	args := map[string]*llx.RawData{
		"__id":                            llx.StringData(rule.ID),
		"id":                              llx.StringData(rule.ID),
		"name":                            llx.StringData(rule.Name),
		"enabled":                         llx.BoolData(rule.Enabled),
		"conditionType":                   llx.StringDataPtr(emptyToNil(c.Type)),
		"conditionThreshold":              llx.NilData,
		"conditionWindowSeconds":          llx.NilData,
		"conditionStatusClass":            llx.NilData,
		"conditionStatusCodes":            llx.NilData,
		"conditionMetric":                 llx.NilData,
		"conditionConsecutiveMinutes":     llx.NilData,
		"conditionSourceTier":             llx.NilData,
		"filterModelIds":                  llx.ArrayData(convertStringSlice(f.Models), types.String),
		"filterServiceTiers":              llx.ArrayData(convertStringSlice(f.ServiceTiers), types.String),
		"filterObservabilityTags":         llx.ArrayData(convertStringSlice(f.ObservabilityTags), types.String),
		"emailNotificationsEnabled":       llx.BoolData(email.Enabled),
		"emailNotificationAddresses":      llx.ArrayData(convertStringSlice(email.Addresses), types.String),
		"emailNotifiesOrganizationOwners": llx.BoolData(email.OrgOwners),
		"emailNotifiesProjectOwners":      llx.BoolData(email.ProjectOwners),
		"webhookNotificationsEnabled":     llx.BoolData(rule.Notifications.Webhook.Enabled),
		"createdAt":                       llx.TimeDataPtr(unixToNullableTime(rule.CreatedAt)),
		"updatedAt":                       llx.TimeDataPtr(unixToNullableTime(rule.UpdatedAt)),
		"version":                         llx.IntData(rule.Version),
	}
	if c.JSON.Threshold.Valid() {
		args["conditionThreshold"] = llx.FloatData(c.Threshold)
	}

	switch c.Type {
	case "error_rate":
		er := c.AsErrorRate()
		args["conditionWindowSeconds"] = llx.IntData(er.WindowSeconds)
		args["conditionStatusClass"] = llx.StringDataPtr(emptyToNil(er.StatusClass))
		codes := make([]any, 0, len(er.StatusCodes))
		for _, code := range er.StatusCodes {
			codes = append(codes, code)
		}
		args["conditionStatusCodes"] = llx.ArrayData(codes, types.Int)
	case "rate_limit_utilization":
		rl := c.AsRateLimitUtilization()
		args["conditionMetric"] = llx.StringDataPtr(emptyToNil(rl.Metric))
		args["conditionConsecutiveMinutes"] = llx.IntData(rl.ConsecutiveMinutes)
	case "service_tier_fallback_rate":
		args["conditionSourceTier"] = llx.StringDataPtr(emptyToNil(c.AsServiceTierFallbackRate().SourceTier))
	}
	return args
}

func newHealthAlertRule(runtime *plugin.Runtime, rule openai.HealthAlertRule) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "openai.healthAlertRule", healthAlertRuleArgs(rule))
	if err != nil {
		return nil, err
	}
	mqlRule := res.(*mqlOpenaiHealthAlertRule)
	mqlRule.cacheModelIDs = rule.Filters.Models
	mqlRule.cacheProjectIDs = rule.Filters.ProjectIDs
	return mqlRule, nil
}

// collectHealthAlertRules walks a health alert rule pager into resources.
func collectHealthAlertRules(runtime *plugin.Runtime, pager cursorPager[openai.HealthAlertRule], what string) ([]any, error) {
	res := []any{}
	err := walkPages(pager,
		func(rule openai.HealthAlertRule) string { return rule.ID },
		func(rule openai.HealthAlertRule) error {
			mqlRule, err := newHealthAlertRule(runtime, rule)
			if err != nil {
				return err
			}
			res = append(res, mqlRule)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, what)
	}
	return res, nil
}

func (r *mqlOpenai) healthAlertRules() ([]any, error) {
	client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.healthAlertRules")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	pager := client.Admin.Organization.Health.AlertRules.ListAutoPaging(context.Background(),
		openai.AdminOrganizationHealthAlertRuleListParams{Limit: openai.Int(100)})
	return collectHealthAlertRules(r.MqlRuntime, pager, "organization health alert rules")
}

func (r *mqlOpenaiProject) healthAlertRules() ([]any, error) {
	client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.project.healthAlertRules")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	pager := client.Admin.Organization.Projects.Health.AlertRules.ListAutoPaging(context.Background(), r.Id.Data,
		openai.AdminOrganizationProjectHealthAlertRuleListParams{Limit: openai.Int(100)})
	return collectHealthAlertRules(r.MqlRuntime, pager, "health alert rules of project "+r.Id.Data)
}

func (r *mqlOpenaiHealthAlertRule) filterModels() ([]any, error) {
	return modelsNamed(r.MqlRuntime, r.cacheModelIDs)
}

func (r *mqlOpenaiHealthAlertRule) filterProjects() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheProjectIDs {
		p, err := resolveProject(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if p == nil {
			log.Debug().Str("rule", r.Id.Data).Str("project", id).
				Msg("openai> health alert rule names a project the organization does not list, leaving it out")
			continue
		}
		res = append(res, p)
	}
	return res, nil
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/http"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

const monitorNotificationRulePageSize = int64(100)

// monitorNotificationRuleLister is the part of MonitorsApi the walk needs.
type monitorNotificationRuleLister interface {
	GetMonitorNotificationRules(ctx context.Context, o ...datadogV2.GetMonitorNotificationRulesOptionalParameters) (datadogV2.MonitorNotificationRuleListResponse, *http.Response, error)
}

// listMonitorNotificationRules walks every page of notification rules. The
// response reports no total, so the walk ends on a short or empty page, or on
// a page repeating rules already seen.
func listMonitorNotificationRules(ctx context.Context, api monitorNotificationRuleLister) ([]datadogV2.MonitorNotificationRuleData, *http.Response, error) {
	return walkPagedList("monitor notification rules", monitorNotificationRulePageSize,
		func(d datadogV2.MonitorNotificationRuleData) string { return d.GetId() },
		func(page int64) ([]datadogV2.MonitorNotificationRuleData, int64, *http.Response, error) {
			resp, httpResp, err := api.GetMonitorNotificationRules(ctx,
				*datadogV2.NewGetMonitorNotificationRulesOptionalParameters().
					WithPage(int32(page)).
					WithPerPage(int32(monitorNotificationRulePageSize)))
			if err != nil {
				return nil, 0, httpResp, err
			}
			return resp.GetData(), 0, httpResp, nil
		})
}

// monitorNotificationRuleArgs maps a rule. The filter is a union of tags and a
// scope query; the member that is not set reads null.
func monitorNotificationRuleArgs(d datadogV2.MonitorNotificationRuleData) (map[string]*llx.RawData, []datadogV2.MonitorNotificationRuleCondition) {
	attrs := d.GetAttributes()

	filterTags, filterScope := llx.NilData, llx.NilData
	if f, ok := attrs.GetFilterOk(); ok && f != nil {
		if f.MonitorNotificationRuleFilterTags != nil {
			filterTags = llx.ArrayData(toAnyStrings(f.MonitorNotificationRuleFilterTags.Tags), types.String)
		}
		if f.MonitorNotificationRuleFilterScope != nil {
			filterScope = llx.StringData(f.MonitorNotificationRuleFilterScope.Scope)
		}
	}

	var conditions []datadogV2.MonitorNotificationRuleCondition
	fallback := []string{}
	if cr, ok := attrs.GetConditionalRecipientsOk(); ok && cr != nil {
		conditions = cr.Conditions
		fallback = cr.FallbackRecipients
	}

	// Dynamic recipients exclude conditional ones, so the two never compete
	// for fallbackRecipients.
	dynamicType, dynamicChannels := llx.NilData, llx.NilData
	if dr, ok := attrs.GetDynamicRecipientsOk(); ok && dr != nil {
		dynamicType = llx.StringData(string(dr.Type))
		channels := make([]any, 0, len(dr.ChannelTypes))
		for _, c := range dr.ChannelTypes {
			channels = append(channels, string(c))
		}
		dynamicChannels = llx.ArrayData(channels, types.String)
		if len(fallback) == 0 {
			fallback = dr.FallbackRecipients
		}
	}

	var isThreaded *bool
	if o, ok := attrs.GetRuleOptionsOk(); ok && o != nil {
		v := o.IsThreaded
		isThreaded = &v
	}
	var bundleDuration *int32
	var bundleEnabled *bool
	if b, ok := attrs.GetBundleConfigOk(); ok && b != nil {
		bundleDuration = b.Duration
		bundleEnabled = b.Enabled
	}

	return map[string]*llx.RawData{
		"id":                            llx.StringData(d.GetId()),
		"name":                          llx.StringDataPtr(attrs.Name),
		"filterTags":                    filterTags,
		"filterScope":                   filterScope,
		"recipients":                    llx.ArrayData(toAnyStrings(attrs.Recipients), types.String),
		"fallbackRecipients":            llx.ArrayData(toAnyStrings(fallback), types.String),
		"isThreaded":                    llx.BoolDataPtr(isThreaded),
		"bundleDuration":                llx.IntDataPtr(bundleDuration),
		"bundleEnabled":                 llx.BoolDataPtr(bundleEnabled),
		"dynamicRecipientsType":         dynamicType,
		"dynamicRecipientsChannelTypes": dynamicChannels,
		"createdAt":                     llx.TimeDataPtr(attrs.Created),
		"modifiedAt":                    llx.TimeDataPtr(attrs.Modified),
	}, conditions
}

func monitorNotificationRuleCreatorId(d datadogV2.MonitorNotificationRuleData) string {
	rels, ok := d.GetRelationshipsOk()
	if !ok || rels == nil || rels.CreatedBy == nil {
		return ""
	}
	if data := rels.CreatedBy.Data.Get(); data != nil {
		return data.GetId()
	}
	return ""
}

func createMonitorNotificationRuleConditions(runtime *plugin.Runtime, ruleId string, conditions []datadogV2.MonitorNotificationRuleCondition) ([]any, error) {
	out := make([]any, 0, len(conditions))
	for i, c := range conditions {
		res, err := CreateResource(runtime, "datadog.monitorNotificationRule.condition", map[string]*llx.RawData{
			// Conditions carry no identifier, so position keys them.
			"__id":       llx.StringData(fmt.Sprintf("datadog.monitorNotificationRule/%s/condition/%d", ruleId, i)),
			"scope":      llx.StringData(c.Scope),
			"recipients": llx.ArrayData(toAnyStrings(c.Recipients), types.String),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDatadog) monitorNotificationRules() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewMonitorsApi(conn.ApiClient())

	rules, httpResp, err := listMonitorNotificationRules(conn.AuthCtx(), api)
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err, llx.WithPermissions("monitors_read"))
		}
		return nil, err
	}

	all := make([]any, 0, len(rules))
	for _, d := range rules {
		args, conditions := monitorNotificationRuleArgs(d)
		conds, err := createMonitorNotificationRuleConditions(r.MqlRuntime, d.GetId(), conditions)
		if err != nil {
			return nil, err
		}
		args["conditions"] = llx.ArrayData(conds, types.Resource("datadog.monitorNotificationRule.condition"))
		res, err := CreateResource(r.MqlRuntime, "datadog.monitorNotificationRule", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogMonitorNotificationRule).cacheCreatorId = monitorNotificationRuleCreatorId(d)
		all = append(all, res)
	}
	return all, nil
}

type mqlDatadogMonitorNotificationRuleInternal struct {
	cacheCreatorId string
}

func (r *mqlDatadogMonitorNotificationRule) id() (string, error) {
	return "datadog.monitorNotificationRule/" + r.Id.Data, nil
}

func (r *mqlDatadogMonitorNotificationRule) createdBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.cacheCreatorId, &r.CreatedBy)
}

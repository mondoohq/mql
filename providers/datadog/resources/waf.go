// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"time"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

// --- Shared shapes ---

type wafScope struct {
	env     string
	service string
}

func wafScopesData(scopes []wafScope) *llx.RawData {
	out := make([]any, 0, len(scopes))
	for _, s := range scopes {
		out = append(out, map[string]any{"env": s.env, "service": s.service})
	}
	return llx.ArrayData(out, types.Dict)
}

func wafInputData(address string, keyPath []string) map[string]any {
	return map[string]any{"address": address, "keyPath": toAnyStrings(keyPath)}
}

// wafCondition is the common shape of the conditions of custom rules and
// exclusion filters, which the SDK models as two types.
type wafCondition struct {
	operator      string
	inputs        []any
	values        []string
	regex         *string
	value         *string
	valueType     *string
	dataList      *string
	caseSensitive *bool
	minLength     *int64
}

func wafConditionOptions(c *wafCondition, o *datadogV2.ApplicationSecurityWafCustomRuleConditionOptions) {
	if o == nil {
		return
	}
	c.caseSensitive = o.CaseSensitive
	c.minLength = o.MinLength
}

func wafCustomRuleCondition(c datadogV2.ApplicationSecurityWafCustomRuleCondition) wafCondition {
	p := c.Parameters
	out := wafCondition{
		operator: string(c.Operator),
		inputs:   make([]any, 0, len(p.Inputs)),
		values:   p.List,
		regex:    p.Regex,
		value:    p.Value,
		dataList: p.Data,
	}
	for _, in := range p.Inputs {
		out.inputs = append(out.inputs, wafInputData(string(in.Address), in.KeyPath))
	}
	if p.Type != nil {
		v := string(*p.Type)
		out.valueType = &v
	}
	wafConditionOptions(&out, p.Options)
	return out
}

func wafExclusionFilterCondition(c datadogV2.ApplicationSecurityWafExclusionFilterCondition) wafCondition {
	p := c.Parameters
	out := wafCondition{
		operator: string(c.Operator),
		inputs:   make([]any, 0, len(p.Inputs)),
		values:   p.List,
		regex:    p.Regex,
	}
	for _, in := range p.Inputs {
		out.inputs = append(out.inputs, wafInputData(in.Address, in.KeyPath))
	}
	wafConditionOptions(&out, p.Options)
	return out
}

func wafConditionArgs(id string, c wafCondition) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringData(id),
		"operator":      llx.StringData(c.operator),
		"inputs":        llx.ArrayData(c.inputs, types.Dict),
		"values":        llx.ArrayData(toAnyStrings(c.values), types.String),
		"regex":         llx.StringDataPtr(c.regex),
		"value":         llx.StringDataPtr(c.value),
		"valueType":     llx.StringDataPtr(c.valueType),
		"dataList":      llx.StringDataPtr(c.dataList),
		"caseSensitive": llx.BoolDataPtr(c.caseSensitive),
		"minLength":     llx.IntDataPtr(c.minLength),
	}
}

func createWafConditions(runtime *plugin.Runtime, parentId string, conditions []wafCondition) ([]any, error) {
	out := make([]any, 0, len(conditions))
	for i, c := range conditions {
		// Conditions carry no identifier, so position keys them.
		res, err := CreateResource(runtime, "datadog.wafCondition", wafConditionArgs(fmt.Sprintf("%s/condition/%d", parentId, i), c))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// wafMetadata is the creation and modification record every WAF object has.
type wafMetadata struct {
	addedAt    *time.Time
	addedBy    string
	modifiedAt *time.Time
	modifiedBy string
}

func strOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// --- Policies ---

func wafPolicyArgs(d datadogV2.ApplicationSecurityPolicyData) (map[string]*llx.RawData, wafMetadata) {
	id := strOrEmpty(d.Id)
	args := map[string]*llx.RawData{
		"id":          llx.StringData(id),
		"name":        llx.NilData,
		"description": llx.NilData,
		"isDefault":   llx.NilData,
		"version":     llx.NilData,
	}
	var meta wafMetadata
	if m := d.Meta; m != nil {
		meta = wafMetadata{addedAt: m.AddedAt, addedBy: strOrEmpty(m.AddedBy), modifiedAt: m.ModifiedAt, modifiedBy: strOrEmpty(m.ModifiedBy)}
	}
	args["createdAt"] = llx.TimeDataPtr(meta.addedAt)
	args["modifiedAt"] = llx.TimeDataPtr(meta.modifiedAt)

	presets := []any{}
	scopes := []wafScope{}
	if a := d.Attributes; a != nil {
		args["name"] = llx.StringData(a.Name)
		args["description"] = llx.StringData(a.Description)
		args["isDefault"] = llx.BoolDataPtr(a.IsDefault)
		args["version"] = llx.IntDataPtr(a.Version)
		for _, p := range a.ProtectionPresets {
			presets = append(presets, string(p))
		}
		for _, s := range a.Scope {
			scopes = append(scopes, wafScope{env: s.Env, service: s.Service})
		}
	}
	args["protectionPresets"] = llx.ArrayData(presets, types.String)
	args["scopes"] = wafScopesData(scopes)
	return args, meta
}

func wafRuleOverrideArgs(policyId string, i int, o datadogV2.ApplicationSecurityPolicyRuleOverride) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                          llx.StringData(fmt.Sprintf("datadog.wafPolicy/%s/ruleOverride/%d", policyId, i)),
		"ruleId":                        llx.StringData(o.Id),
		"enabled":                       llx.BoolData(o.Enabled),
		"blocking":                      llx.BoolData(o.Blocking),
		"extendedDataCollectionEnabled": llx.BoolDataPtr(o.ExtendedDataCollection),
	}
}

func (r *mqlDatadog) wafPolicies() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewApplicationSecurityApi(conn.ApiClient())

	resp, httpResp, err := api.ListApplicationSecurityWAFPolicies(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	out := make([]any, 0, len(resp.Data))
	for _, d := range resp.Data {
		args, meta := wafPolicyArgs(d)
		id := args["id"].Value.(string)
		if id == "" {
			continue
		}
		var overrides []any
		if d.Attributes != nil {
			overrides = make([]any, 0, len(d.Attributes.Rules))
			for i, o := range d.Attributes.Rules {
				res, err := CreateResource(r.MqlRuntime, "datadog.wafPolicy.ruleOverride", wafRuleOverrideArgs(id, i, o))
				if err != nil {
					return nil, err
				}
				overrides = append(overrides, res)
			}
		}
		args["ruleOverrides"] = llx.ArrayData(overrides, types.Resource("datadog.wafPolicy.ruleOverride"))
		res, err := CreateResource(r.MqlRuntime, "datadog.wafPolicy", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogWafPolicy).meta = meta
		out = append(out, res)
	}
	return out, nil
}

type mqlDatadogWafPolicyInternal struct {
	meta wafMetadata
}

func (r *mqlDatadogWafPolicy) id() (string, error) {
	return "datadog.wafPolicy/" + r.Id.Data, nil
}

func (r *mqlDatadogWafPolicy) createdBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.meta.addedBy, &r.CreatedBy)
}

func (r *mqlDatadogWafPolicy) modifiedBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.meta.modifiedBy, &r.ModifiedBy)
}

// customRules scans the already-listed custom rules for those with a setting
// for this policy.
func (r *mqlDatadogWafPolicy) customRules() ([]any, error) {
	root, err := datadogRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rules := root.GetWafCustomRules()
	if rules.Error != nil {
		return nil, rules.Error
	}
	out := []any{}
	for _, item := range rules.Data {
		rule, ok := item.(*mqlDatadogWafCustomRule)
		if !ok {
			continue
		}
		for _, id := range rule.policyIds {
			if id == r.Id.Data {
				out = append(out, rule)
				break
			}
		}
	}
	return out, nil
}

// --- Custom rules ---

func wafCustomRuleArgs(d datadogV2.ApplicationSecurityWafCustomRuleData) (map[string]*llx.RawData, wafMetadata, []wafCondition) {
	id := strOrEmpty(d.Id)
	args := map[string]*llx.RawData{
		"id":               llx.StringData(id),
		"name":             llx.NilData,
		"enabled":          llx.NilData,
		"blocking":         llx.NilData,
		"category":         llx.NilData,
		"type":             llx.NilData,
		"actionType":       llx.NilData,
		"actionStatusCode": llx.NilData,
		"pathGlob":         llx.NilData,
		"expiresAt":        llx.NilData,
	}
	var meta wafMetadata
	var conditions []wafCondition
	transformers := []any{}
	scopes := []wafScope{}

	if a := d.Attributes; a != nil {
		args["name"] = llx.StringData(a.Name)
		args["enabled"] = llx.BoolData(a.Enabled)
		args["blocking"] = llx.BoolData(a.Blocking)
		args["category"] = llx.StringData(string(a.Tags.Category))
		args["type"] = llx.StringData(a.Tags.Type)
		args["pathGlob"] = llx.StringDataPtr(a.PathGlob)
		if a.ExpireAtSeconds != nil {
			args["expiresAt"] = llx.TimeDataPtr(epochSecondsToTimePtr(*a.ExpireAtSeconds))
		}
		if act := a.Action; act != nil {
			args["actionType"] = llx.StringData(string(act.Action))
			if act.Parameters != nil {
				args["actionStatusCode"] = llx.IntDataPtr(act.Parameters.StatusCode)
			}
		}
		for _, c := range a.Conditions {
			conditions = append(conditions, wafCustomRuleCondition(c))
		}
		for _, t := range a.Transformers {
			transformers = append(transformers, string(t))
		}
		for _, s := range a.Scope {
			scopes = append(scopes, wafScope{env: s.Env, service: s.Service})
		}
		if m := a.Metadata; m != nil {
			meta = wafMetadata{addedAt: m.AddedAt, addedBy: strOrEmpty(m.AddedBy), modifiedAt: m.ModifiedAt, modifiedBy: strOrEmpty(m.ModifiedBy)}
		}
	}
	args["transformers"] = llx.ArrayData(transformers, types.String)
	args["scopes"] = wafScopesData(scopes)
	args["createdAt"] = llx.TimeDataPtr(meta.addedAt)
	args["modifiedAt"] = llx.TimeDataPtr(meta.modifiedAt)
	return args, meta, conditions
}

func wafPolicySettingArgs(ruleId string, p datadogV2.ApplicationSecurityWafCustomRulePolicy) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		// A rule has at most one setting per policy, so the policy keys it.
		"__id":     llx.StringData(fmt.Sprintf("datadog.wafCustomRule/%s/policySetting/%s", ruleId, p.PolicyId)),
		"enabled":  llx.BoolDataPtr(p.Enabled),
		"blocking": llx.BoolDataPtr(p.Blocking),
	}
}

func (r *mqlDatadog) wafCustomRules() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewApplicationSecurityApi(conn.ApiClient())

	resp, httpResp, err := api.ListApplicationSecurityWAFCustomRules(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	out := make([]any, 0, len(resp.Data))
	for _, d := range resp.Data {
		args, meta, conditions := wafCustomRuleArgs(d)
		id := args["id"].Value.(string)
		if id == "" {
			continue
		}
		conds, err := createWafConditions(r.MqlRuntime, "datadog.wafCustomRule/"+id, conditions)
		if err != nil {
			return nil, err
		}
		args["conditions"] = llx.ArrayData(conds, types.Resource("datadog.wafCondition"))

		var policyIds []string
		settings := []any{}
		if d.Attributes != nil {
			for _, p := range d.Attributes.Policies {
				res, err := CreateResource(r.MqlRuntime, "datadog.wafCustomRule.policySetting", wafPolicySettingArgs(id, p))
				if err != nil {
					return nil, err
				}
				res.(*mqlDatadogWafCustomRulePolicySetting).cachePolicyId = p.PolicyId
				settings = append(settings, res)
				policyIds = append(policyIds, p.PolicyId)
			}
		}
		args["policySettings"] = llx.ArrayData(settings, types.Resource("datadog.wafCustomRule.policySetting"))

		res, err := CreateResource(r.MqlRuntime, "datadog.wafCustomRule", args)
		if err != nil {
			return nil, err
		}
		rule := res.(*mqlDatadogWafCustomRule)
		rule.meta = meta
		rule.policyIds = policyIds
		out = append(out, rule)
	}
	return out, nil
}

type mqlDatadogWafCustomRuleInternal struct {
	meta      wafMetadata
	policyIds []string
}

func (r *mqlDatadogWafCustomRule) id() (string, error) {
	return "datadog.wafCustomRule/" + r.Id.Data, nil
}

func (r *mqlDatadogWafCustomRule) createdBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.meta.addedBy, &r.CreatedBy)
}

func (r *mqlDatadogWafCustomRule) modifiedBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.meta.modifiedBy, &r.ModifiedBy)
}

type mqlDatadogWafCustomRulePolicySettingInternal struct {
	cachePolicyId string
}

// policy resolves the setting's policy against the already-listed policies.
func (r *mqlDatadogWafCustomRulePolicySetting) policy() (*mqlDatadogWafPolicy, error) {
	if r.cachePolicyId == "" {
		r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := datadogRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	policies := root.GetWafPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	for _, item := range policies.Data {
		if p, ok := item.(*mqlDatadogWafPolicy); ok && p.Id.Data == r.cachePolicyId {
			return p, nil
		}
	}
	r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- Exclusion filters ---

func wafExclusionFilterArgs(d datadogV2.ApplicationSecurityWafExclusionFilterResource) (map[string]*llx.RawData, wafMetadata, []wafCondition, []datadogV2.ApplicationSecurityWafExclusionFilterRulesTarget) {
	id := strOrEmpty(d.Id)
	args := map[string]*llx.RawData{
		"id":          llx.StringData(id),
		"description": llx.NilData,
		"enabled":     llx.NilData,
		"pathGlob":    llx.NilData,
		"onMatch":     llx.NilData,
		"eventQuery":  llx.NilData,
		"searchQuery": llx.NilData,
	}
	var meta wafMetadata
	var conditions []wafCondition
	var targets []datadogV2.ApplicationSecurityWafExclusionFilterRulesTarget
	inputs := []any{}
	scopes := []wafScope{}
	var ipList, parameters []string

	if a := d.Attributes; a != nil {
		args["description"] = llx.StringDataPtr(a.Description)
		args["enabled"] = llx.BoolDataPtr(a.Enabled)
		args["pathGlob"] = llx.StringDataPtr(a.PathGlob)
		args["eventQuery"] = llx.StringDataPtr(a.EventQuery)
		args["searchQuery"] = llx.StringDataPtr(a.SearchQuery)
		if a.OnMatch != nil {
			args["onMatch"] = llx.StringData(string(*a.OnMatch))
		}
		ipList, parameters = a.IpList, a.Parameters
		for _, in := range a.Inputs {
			inputs = append(inputs, wafInputData(in.Address, in.KeyPath))
		}
		for _, c := range a.Conditions {
			conditions = append(conditions, wafExclusionFilterCondition(c))
		}
		for _, s := range a.Scope {
			scopes = append(scopes, wafScope{env: strOrEmpty(s.Env), service: strOrEmpty(s.Service)})
		}
		targets = a.RulesTarget
		if m := a.Metadata; m != nil {
			meta = wafMetadata{addedAt: m.AddedAt, addedBy: strOrEmpty(m.AddedBy), modifiedAt: m.ModifiedAt, modifiedBy: strOrEmpty(m.ModifiedBy)}
		}
	}
	args["ipList"] = llx.ArrayData(toAnyStrings(ipList), types.String)
	args["parameters"] = llx.ArrayData(toAnyStrings(parameters), types.String)
	args["inputs"] = llx.ArrayData(inputs, types.Dict)
	args["scopes"] = wafScopesData(scopes)
	args["createdAt"] = llx.TimeDataPtr(meta.addedAt)
	args["modifiedAt"] = llx.TimeDataPtr(meta.modifiedAt)
	return args, meta, conditions, targets
}

func wafRulesTargetArgs(filterId string, i int, t datadogV2.ApplicationSecurityWafExclusionFilterRulesTarget) map[string]*llx.RawData {
	var category, tagType *string
	if t.Tags != nil {
		category, tagType = t.Tags.Category, t.Tags.Type
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(fmt.Sprintf("datadog.wafExclusionFilter/%s/rulesTarget/%d", filterId, i)),
		"ruleId":      llx.StringDataPtr(t.RuleId),
		"ruleName":    llx.StringDataPtr(t.RuleName),
		"tagCategory": llx.StringDataPtr(category),
		"tagType":     llx.StringDataPtr(tagType),
	}
}

func (r *mqlDatadog) wafExclusionFilters() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewApplicationSecurityApi(conn.ApiClient())

	resp, httpResp, err := api.ListApplicationSecurityWafExclusionFilters(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	out := make([]any, 0, len(resp.Data))
	for _, d := range resp.Data {
		args, meta, conditions, targets := wafExclusionFilterArgs(d)
		id := args["id"].Value.(string)
		if id == "" {
			continue
		}
		conds, err := createWafConditions(r.MqlRuntime, "datadog.wafExclusionFilter/"+id, conditions)
		if err != nil {
			return nil, err
		}
		args["conditions"] = llx.ArrayData(conds, types.Resource("datadog.wafCondition"))

		rulesTargets := make([]any, 0, len(targets))
		for i, t := range targets {
			res, err := CreateResource(r.MqlRuntime, "datadog.wafExclusionFilter.rulesTarget", wafRulesTargetArgs(id, i, t))
			if err != nil {
				return nil, err
			}
			res.(*mqlDatadogWafExclusionFilterRulesTarget).cacheRuleId = strOrEmpty(t.RuleId)
			rulesTargets = append(rulesTargets, res)
		}
		args["rulesTargets"] = llx.ArrayData(rulesTargets, types.Resource("datadog.wafExclusionFilter.rulesTarget"))

		res, err := CreateResource(r.MqlRuntime, "datadog.wafExclusionFilter", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogWafExclusionFilter).meta = meta
		out = append(out, res)
	}
	return out, nil
}

type mqlDatadogWafExclusionFilterInternal struct {
	meta wafMetadata
}

func (r *mqlDatadogWafExclusionFilter) id() (string, error) {
	return "datadog.wafExclusionFilter/" + r.Id.Data, nil
}

func (r *mqlDatadogWafExclusionFilter) createdBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.meta.addedBy, &r.CreatedBy)
}

func (r *mqlDatadogWafExclusionFilter) modifiedBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.meta.modifiedBy, &r.ModifiedBy)
}

type mqlDatadogWafExclusionFilterRulesTargetInternal struct {
	cacheRuleId string
}

// customRule resolves the targeted rule against the already-listed custom
// rules. Datadog-managed rules are not listed there, so they read null.
func (r *mqlDatadogWafExclusionFilterRulesTarget) customRule() (*mqlDatadogWafCustomRule, error) {
	if r.cacheRuleId == "" {
		r.CustomRule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := datadogRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rules := root.GetWafCustomRules()
	if rules.Error != nil {
		return nil, rules.Error
	}
	for _, item := range rules.Data {
		if rule, ok := item.(*mqlDatadogWafCustomRule); ok && rule.Id.Data == r.cacheRuleId {
			return rule, nil
		}
	}
	r.CustomRule.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

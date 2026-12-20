// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

// sdsRule is the common shape of a Sensitive Data Scanner rule. Groups that
// scan logs, RUM, events and APM data return their rules through one type, and
// Agent Observability groups through a union of three, so both are read into
// this before becoming resources.
type sdsRule struct {
	id                 string
	groupId            string
	name               *string
	description        *string
	isEnabled          *bool
	pattern            *string
	ruleType           *string
	priority           *int64
	priorityLevel      *string
	namespaces         []string
	excludedNamespaces []string
	tags               []string
	textReplacement    *datadogV2.SensitiveDataScannerTextReplacement
	suppressions       *datadogV2.SensitiveDataScannerSuppressions
	standardPatternId  string
}

func sdsRuleFromIncluded(item datadogV2.SensitiveDataScannerRuleIncludedItem) sdsRule {
	attrs := item.GetAttributes()
	rule := sdsRule{
		id:                 item.GetId(),
		name:               attrs.Name,
		description:        attrs.Description,
		isEnabled:          attrs.IsEnabled,
		pattern:            attrs.Pattern,
		priority:           attrs.Priority,
		namespaces:         attrs.Namespaces,
		excludedNamespaces: attrs.ExcludedNamespaces,
		tags:               attrs.Tags,
		textReplacement:    attrs.TextReplacement,
		suppressions:       attrs.Suppressions,
	}
	if rels, ok := item.GetRelationshipsOk(); ok && rels != nil {
		if g, ok := rels.GetGroupOk(); ok && g != nil {
			if d, ok := g.GetDataOk(); ok && d != nil {
				rule.groupId = d.GetId()
			}
		}
		if sp, ok := rels.GetStandardPatternOk(); ok && sp != nil {
			if d, ok := sp.GetDataOk(); ok && d != nil {
				rule.standardPatternId = d.GetId()
			}
		}
	}
	return rule
}

func sdsRuleFromTarget(item datadogV2.SensitiveDataScannerTargetRuleIncludedItem) sdsRule {
	rule := sdsRule{id: item.GetId()}
	if attrs, ok := item.GetAttributesOk(); ok && attrs != nil {
		switch {
		case attrs.SensitiveDataScannerCustomRegexRuleAttributes != nil:
			a := attrs.SensitiveDataScannerCustomRegexRuleAttributes
			ruleType := string(a.RuleType)
			pattern := a.Pattern
			rule.name, rule.description, rule.isEnabled = a.Name, a.Description, a.IsEnabled
			rule.pattern, rule.ruleType = &pattern, &ruleType
			rule.priorityLevel = sdsPriorityLevel(a.Priority)
			rule.namespaces, rule.excludedNamespaces, rule.tags = a.Namespaces, a.ExcludedNamespaces, a.Tags
			rule.textReplacement, rule.suppressions = a.TextReplacement, a.Suppressions
		case attrs.SensitiveDataScannerStandardRegexRuleAttributes != nil:
			a := attrs.SensitiveDataScannerStandardRegexRuleAttributes
			ruleType := string(a.RuleType)
			rule.name, rule.description, rule.isEnabled = a.Name, a.Description, a.IsEnabled
			rule.ruleType = &ruleType
			rule.priorityLevel = sdsPriorityLevel(a.Priority)
			rule.namespaces, rule.excludedNamespaces, rule.tags = a.Namespaces, a.ExcludedNamespaces, a.Tags
			rule.textReplacement, rule.suppressions = a.TextReplacement, a.Suppressions
		case attrs.SensitiveDataScannerMachineLearningRuleAttributes != nil:
			a := attrs.SensitiveDataScannerMachineLearningRuleAttributes
			ruleType := string(a.RuleType)
			rule.name, rule.description, rule.isEnabled = a.Name, a.Description, a.IsEnabled
			rule.ruleType = &ruleType
			rule.priorityLevel = sdsPriorityLevel(a.Priority)
			rule.namespaces, rule.excludedNamespaces, rule.tags = a.Namespaces, a.ExcludedNamespaces, a.Tags
			rule.textReplacement, rule.suppressions = a.TextReplacement, a.Suppressions
		}
	}
	if rels, ok := item.GetRelationshipsOk(); ok && rels != nil {
		if g, ok := rels.GetGroupOk(); ok && g != nil {
			if d, ok := g.GetDataOk(); ok && d != nil {
				rule.groupId = d.GetId()
			}
		}
		if sr, ok := rels.GetStandardRuleOk(); ok && sr != nil {
			if d, ok := sr.GetDataOk(); ok && d != nil {
				rule.standardPatternId = d.Id
			}
		}
	}
	return rule
}

func sdsPriorityLevel(p *datadogV2.SensitiveDataScannerRulePriority) *string {
	if p == nil {
		return nil
	}
	v := string(*p)
	return &v
}

// sdsRulesByGroup assigns rules to the groups listing them. A group's own rule
// list decides the order; a rule naming a group that does not list it is
// appended after, so a response that fills only one side of the relationship
// still places every rule.
func sdsRulesByGroup(groupRuleIds map[string][]string, rules []sdsRule) map[string][]sdsRule {
	byId := make(map[string]sdsRule, len(rules))
	for _, r := range rules {
		if r.id != "" {
			byId[r.id] = r
		}
	}
	placed := map[string]bool{}
	out := make(map[string][]sdsRule, len(groupRuleIds))
	for groupId, ids := range groupRuleIds {
		for _, id := range ids {
			if r, ok := byId[id]; ok && !placed[id] {
				out[groupId] = append(out[groupId], r)
				placed[id] = true
			}
		}
	}
	for _, r := range rules {
		if r.id == "" || placed[r.id] {
			continue
		}
		if _, ok := groupRuleIds[r.groupId]; ok {
			out[r.groupId] = append(out[r.groupId], r)
			placed[r.id] = true
		}
	}
	return out
}

func sdsRuleArgs(rule sdsRule) map[string]*llx.RawData {
	var replacementType, replacementString *string
	var replacementChars *int64
	if tr := rule.textReplacement; tr != nil {
		if tr.Type != nil {
			v := string(*tr.Type)
			replacementType = &v
		}
		replacementString = tr.ReplacementString
		replacementChars = tr.NumberOfChars
	}
	startsWith, endsWith, exactMatch, recommended := sdsSuppressionArgs(rule.suppressions)
	return map[string]*llx.RawData{
		"id":                            llx.StringData(rule.id),
		"name":                          llx.StringDataPtr(rule.name),
		"description":                   llx.StringDataPtr(rule.description),
		"isEnabled":                     llx.BoolDataPtr(rule.isEnabled),
		"pattern":                       llx.StringDataPtr(rule.pattern),
		"ruleType":                      llx.StringDataPtr(rule.ruleType),
		"priority":                      llx.IntDataPtr(rule.priority),
		"priorityLevel":                 llx.StringDataPtr(rule.priorityLevel),
		"namespaces":                    llx.ArrayData(toAnyStrings(rule.namespaces), types.String),
		"excludedNamespaces":            llx.ArrayData(toAnyStrings(rule.excludedNamespaces), types.String),
		"tags":                          llx.ArrayData(toAnyStrings(rule.tags), types.String),
		"textReplacementType":           llx.StringDataPtr(replacementType),
		"textReplacementString":         llx.StringDataPtr(replacementString),
		"textReplacementCharacterCount": llx.IntDataPtr(replacementChars),
		"suppressionStartsWith":         startsWith,
		"suppressionEndsWith":           endsWith,
		"suppressionExactMatch":         exactMatch,
		"useRecommendedSuppressions":    recommended,
	}
}

// sdsSuppressionArgs maps the suppressions shared by rules and standard
// patterns. Absent suppressions read as empty lists, which is what they mean:
// no value is exempted.
func sdsSuppressionArgs(s *datadogV2.SensitiveDataScannerSuppressions) (startsWith, endsWith, exactMatch, recommended *llx.RawData) {
	if s == nil {
		empty := llx.ArrayData([]any{}, types.String)
		return empty, empty, empty, llx.NilData
	}
	return llx.ArrayData(toAnyStrings(s.StartsWith), types.String),
		llx.ArrayData(toAnyStrings(s.EndsWith), types.String),
		llx.ArrayData(toAnyStrings(s.ExactMatch), types.String),
		llx.BoolDataPtr(s.UseRecommendedSuppressions)
}

type mqlDatadogSensitiveDataScannerGroupInternal struct {
	cacheRules []sdsRule
}

func (r *mqlDatadogSensitiveDataScannerGroup) rules() ([]any, error) {
	out := make([]any, 0, len(r.cacheRules))
	for _, rule := range r.cacheRules {
		res, err := CreateResource(r.MqlRuntime, "datadog.sensitiveDataScannerRule", sdsRuleArgs(rule))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogSensitiveDataScannerRule).cacheStandardPatternId = rule.standardPatternId
		out = append(out, res)
	}
	return out, nil
}

type mqlDatadogSensitiveDataScannerRuleInternal struct {
	cacheStandardPatternId string
}

func (r *mqlDatadogSensitiveDataScannerRule) id() (string, error) {
	return "datadog.sensitiveDataScannerRule/" + r.Id.Data, nil
}

// standardPattern resolves the rule's pattern against the cached list of
// standard patterns rather than one lookup per rule.
func (r *mqlDatadogSensitiveDataScannerRule) standardPattern() (*mqlDatadogSensitiveDataScannerStandardPattern, error) {
	if r.cacheStandardPatternId == "" {
		r.StandardPattern.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := datadogRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	patterns, err := root.fetchStandardPatterns()
	if err != nil {
		return nil, err
	}
	for _, p := range patterns {
		if p.GetId() == r.cacheStandardPatternId {
			res, err := CreateResource(r.MqlRuntime, "datadog.sensitiveDataScannerStandardPattern", sdsStandardPatternArgs(p))
			if err != nil {
				return nil, err
			}
			return res.(*mqlDatadogSensitiveDataScannerStandardPattern), nil
		}
	}
	r.StandardPattern.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- Standard patterns ---

func (r *mqlDatadog) fetchStandardPatterns() ([]datadogV2.SensitiveDataScannerStandardPatternsResponseItem, error) {
	r.standardPatternsOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
		api := datadogV2.NewSensitiveDataScannerApi(conn.ApiClient())

		resp, httpResp, err := api.ListStandardPatterns(conn.AuthCtx())
		if err != nil {
			if isForbidden(httpResp) {
				err = llx.Forbidden(err)
			}
			r.standardPatternsErr = err
			return
		}
		r.standardPatternsList = resp.GetData()
	})
	return r.standardPatternsList, r.standardPatternsErr
}

func sdsStandardPatternArgs(p datadogV2.SensitiveDataScannerStandardPatternsResponseItem) map[string]*llx.RawData {
	attrs := p.GetAttributes()
	startsWith, endsWith, exactMatch, recommended := sdsSuppressionArgs(attrs.Suppressions)
	return map[string]*llx.RawData{
		"id":                         llx.StringData(p.GetId()),
		"name":                       llx.StringDataPtr(attrs.Name),
		"description":                llx.StringDataPtr(attrs.Description),
		"pattern":                    llx.StringDataPtr(attrs.Pattern),
		"priority":                   llx.IntDataPtr(attrs.Priority),
		"tags":                       llx.ArrayData(toAnyStrings(attrs.Tags), types.String),
		"includedKeywords":           llx.ArrayData(toAnyStrings(attrs.IncludedKeywords), types.String),
		"suppressionStartsWith":      startsWith,
		"suppressionEndsWith":        endsWith,
		"suppressionExactMatch":      exactMatch,
		"useRecommendedSuppressions": recommended,
	}
}

func (r *mqlDatadog) sensitiveDataScannerStandardPatterns() ([]any, error) {
	patterns, err := r.fetchStandardPatterns()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(patterns))
	for _, p := range patterns {
		if p.GetId() == "" {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "datadog.sensitiveDataScannerStandardPattern", sdsStandardPatternArgs(p))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDatadogSensitiveDataScannerStandardPattern) id() (string, error) {
	return "datadog.sensitiveDataScannerStandardPattern/" + r.Id.Data, nil
}

// --- Groups ---

// sdsClassicGroupArgs maps a group that scans logs, RUM, events or APM data.
func sdsClassicGroupArgs(group datadogV2.SensitiveDataScannerGroupIncludedItem) map[string]*llx.RawData {
	attrs := group.GetAttributes()

	productList := make([]any, 0)
	for _, p := range attrs.GetProductList() {
		productList = append(productList, string(p))
	}

	filterQuery := ""
	if f, ok := attrs.GetFilterOk(); ok && f != nil {
		filterQuery = f.GetQuery()
	}

	return map[string]*llx.RawData{
		"id":          llx.StringData(group.GetId()),
		"name":        llx.StringData(attrs.GetName()),
		"description": llx.StringData(attrs.GetDescription()),
		"isEnabled":   llx.BoolData(attrs.GetIsEnabled()),
		"productList": llx.ArrayData(productList, types.String),
		"filter":      llx.StringData(filterQuery),
		"target":      llx.NilData,
		// Only target-scoped groups carry a management mode.
		"managementMode":       llx.NilData,
		"subscribedRuleLabels": llx.NilData,
	}
}

func sdsClassicGroupRuleIds(group datadogV2.SensitiveDataScannerGroupIncludedItem) []string {
	var ids []string
	if rels, ok := group.GetRelationshipsOk(); ok && rels != nil {
		if rules, ok := rels.GetRulesOk(); ok && rules != nil {
			for _, r := range rules.GetData() {
				if id := r.GetId(); id != "" {
					ids = append(ids, id)
				}
			}
		}
	}
	return ids
}

// sdsTargetGroupArgs maps an Agent Observability group. Such a group has no
// product list or filter query, so both read null rather than empty.
func sdsTargetGroupArgs(group datadogV2.SensitiveDataScannerTargetGroupData) map[string]*llx.RawData {
	target := llx.NilData
	if targets := group.Attributes.Targets; len(targets) > 0 {
		target = llx.StringData(string(targets[0].Type))
	}
	managementMode := llx.NilData
	if m := group.Attributes.ManagementMode; m != nil {
		managementMode = llx.StringData(string(*m))
	}
	return map[string]*llx.RawData{
		"managementMode":       managementMode,
		"subscribedRuleLabels": llx.ArrayData(toAnyStrings(group.Attributes.SubscribedRuleLabels), types.String),
		"id":                   llx.StringData(group.Id),
		"name":                 llx.StringData(group.Attributes.Name),
		"description":          llx.StringData(group.Attributes.Description),
		"isEnabled":            llx.BoolData(group.Attributes.IsEnabled),
		"productList":          llx.NilData,
		"filter":               llx.NilData,
		"target":               target,
	}
}

func sdsTargetGroupRuleIds(group datadogV2.SensitiveDataScannerTargetGroupData) []string {
	var ids []string
	for _, r := range group.Relationships.Rules.GetData() {
		if id := r.GetId(); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (r *mqlDatadog) agentObservabilityScanningGroups() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewSensitiveDataScannerApi(conn.ApiClient())

	resp, httpResp, err := api.ListTargetScanningGroups(conn.AuthCtx(), datadogV2.SENSITIVEDATASCANNERGROUPTARGETTYPE_LLM_OBSERVABILITY)
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	rules := make([]sdsRule, 0, len(resp.Included))
	for _, item := range resp.Included {
		rules = append(rules, sdsRuleFromTarget(item))
	}
	groupRuleIds := make(map[string][]string, len(resp.Data))
	for _, g := range resp.Data {
		groupRuleIds[g.Id] = sdsTargetGroupRuleIds(g)
	}
	byGroup := sdsRulesByGroup(groupRuleIds, rules)

	out := make([]any, 0, len(resp.Data))
	for _, g := range resp.Data {
		if g.Id == "" {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "datadog.sensitiveDataScannerGroup", sdsTargetGroupArgs(g))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogSensitiveDataScannerGroup).cacheRules = byGroup[g.Id]
		out = append(out, res)
	}
	return out, nil
}

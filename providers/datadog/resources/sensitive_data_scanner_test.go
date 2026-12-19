// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
)

// Synthetic: a scanning configuration with two groups and three rules, field
// names from the SDK's SensitiveDataScannerGetConfigResponse. Group g-1 lists
// r-2 before r-1, and r-3 names g-2 without g-2 listing it. No target showed
// this.
const sdsConfigPayload = `{
	"data": {"id": "cfg", "type": "sensitive_data_scanner_configuration"},
	"included": [
		{"id": "g-1", "type": "sensitive_data_scanner_group",
		 "attributes": {"name": "PII", "is_enabled": true, "product_list": ["logs"], "filter": {"query": "*"}},
		 "relationships": {"rules": {"data": [{"id": "r-2", "type": "sensitive_data_scanner_rule"}, {"id": "r-1", "type": "sensitive_data_scanner_rule"}]}}},
		{"id": "g-2", "type": "sensitive_data_scanner_group",
		 "attributes": {"name": "Secrets", "is_enabled": false, "product_list": ["apm"]}},
		{"id": "r-1", "type": "sensitive_data_scanner_rule",
		 "attributes": {"name": "card", "is_enabled": true, "priority": 2, "namespaces": ["message"],
		   "text_replacement": {"type": "partial_replacement_from_end", "number_of_chars": 4},
		   "suppressions": {"starts_with": ["4111"], "exact_match": ["0000"], "use_recommended_suppressions": true}},
		 "relationships": {"group": {"data": {"id": "g-1", "type": "sensitive_data_scanner_group"}},
		   "standard_pattern": {"data": {"id": "sp-card", "type": "sensitive_data_scanner_standard_pattern"}}}},
		{"id": "r-2", "type": "sensitive_data_scanner_rule",
		 "attributes": {"name": "custom", "is_enabled": false, "pattern": "acct-[0-9]+",
		   "text_replacement": {"type": "replacement_string", "replacement_string": "[redacted]"}},
		 "relationships": {"group": {"data": {"id": "g-1", "type": "sensitive_data_scanner_group"}}}},
		{"id": "r-3", "type": "sensitive_data_scanner_rule",
		 "attributes": {"name": "token", "is_enabled": true, "pattern": "tok_[a-z]+"},
		 "relationships": {"group": {"data": {"id": "g-2", "type": "sensitive_data_scanner_group"}}}}
	]
}`

func sdsConfigRules(t *testing.T) (map[string][]sdsRule, []datadogV2.SensitiveDataScannerGroupIncludedItem) {
	t.Helper()
	resp := decodeAs[datadogV2.SensitiveDataScannerGetConfigResponse](t, sdsConfigPayload)
	var groups []datadogV2.SensitiveDataScannerGroupIncludedItem
	var rules []sdsRule
	for _, item := range resp.Included {
		if item.SensitiveDataScannerGroupIncludedItem != nil {
			groups = append(groups, *item.SensitiveDataScannerGroupIncludedItem)
		}
		if item.SensitiveDataScannerRuleIncludedItem != nil {
			rules = append(rules, sdsRuleFromIncluded(*item.SensitiveDataScannerRuleIncludedItem))
		}
	}
	if len(groups) != 2 || len(rules) != 3 {
		t.Fatalf("expected 2 groups and 3 rules in the fixture, got %d and %d", len(groups), len(rules))
	}
	ids := map[string][]string{}
	for _, g := range groups {
		ids[g.GetId()] = sdsClassicGroupRuleIds(g)
	}
	return sdsRulesByGroup(ids, rules), groups
}

func ruleIds(rules []sdsRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.id)
	}
	return out
}

func TestSdsRulesByGroup(t *testing.T) {
	byGroup, _ := sdsConfigRules(t)

	// The group's own list decides the order.
	if got := ruleIds(byGroup["g-1"]); len(got) != 2 || got[0] != "r-2" || got[1] != "r-1" {
		t.Fatalf("expected g-1 rules [r-2 r-1], got %v", got)
	}
	// A rule naming a group that does not list it is still placed.
	if got := ruleIds(byGroup["g-2"]); len(got) != 1 || got[0] != "r-3" {
		t.Fatalf("expected g-2 rules [r-3], got %v", got)
	}
}

func TestSdsRuleArgs(t *testing.T) {
	byGroup, _ := sdsConfigRules(t)
	rules := byGroup["g-1"]

	custom := sdsRuleArgs(rules[0])
	if got := custom["pattern"].Value; got != "acct-[0-9]+" {
		t.Fatalf("unexpected pattern %v", got)
	}
	if got := custom["textReplacementType"].Value; got != "replacement_string" {
		t.Fatalf("unexpected textReplacementType %v", got)
	}
	if got := custom["textReplacementString"].Value; got != "[redacted]" {
		t.Fatalf("unexpected textReplacementString %v", got)
	}
	if got := custom["isEnabled"].Value; got != false {
		t.Fatalf("expected isEnabled false, got %v", got)
	}
	// Rules in a logs group have an integer priority and no rule type.
	if v := custom["ruleType"].Value; v != nil {
		t.Fatalf("expected null ruleType, got %v", v)
	}

	card := sdsRuleArgs(rules[1])
	if got := card["priority"].Value; got != int64(2) {
		t.Fatalf("unexpected priority %v", got)
	}
	if got := card["textReplacementCharacterCount"].Value; got != int64(4) {
		t.Fatalf("unexpected textReplacementCharacterCount %v", got)
	}
	if got := card["suppressionStartsWith"].Value.([]any); len(got) != 1 || got[0] != "4111" {
		t.Fatalf("unexpected suppressionStartsWith %v", got)
	}
	if got := card["suppressionExactMatch"].Value.([]any); len(got) != 1 || got[0] != "0000" {
		t.Fatalf("unexpected suppressionExactMatch %v", got)
	}
	if got := card["useRecommendedSuppressions"].Value; got != true {
		t.Fatalf("expected useRecommendedSuppressions true, got %v", got)
	}
	// A standard-pattern rule has no expression of its own.
	if v := card["pattern"].Value; v != nil {
		t.Fatalf("expected null pattern, got %v", v)
	}
	if rules[1].standardPatternId != "sp-card" {
		t.Fatalf("expected standard pattern sp-card, got %q", rules[1].standardPatternId)
	}
	if rules[0].standardPatternId != "" {
		t.Fatalf("expected no standard pattern on a custom rule, got %q", rules[0].standardPatternId)
	}
}

func TestSdsClassicGroupArgs(t *testing.T) {
	_, groups := sdsConfigRules(t)
	args := sdsClassicGroupArgs(groups[0])
	// A logs group has no target and no management mode, which must read
	// null rather than as a group subscribed to no labels.
	for _, field := range []string{"target", "managementMode", "subscribedRuleLabels"} {
		if v := args[field].Value; v != nil {
			t.Errorf("expected %s to be null on a logs group, got %v", field, v)
		}
	}
	if got := args["filter"].Value; got != "*" {
		t.Fatalf("unexpected filter %v", got)
	}
}

// Synthetic: the Agent Observability listing, field names from the SDK's
// SensitiveDataScannerTargetGroupListResponse, with one rule of each kind; no
// target showed this.
const sdsTargetPayload = `{
	"data": [{
		"id": "ag-1", "type": "sensitive_data_scanner_group",
		"attributes": {"name": "Default", "description": "default group", "is_enabled": true, "targets": [{"type": "llm_observability"}],
			"management_mode": "managed", "subscribed_rule_labels": ["pii", "credentials"]},
		"relationships": {"rules": {"data": [{"id": "tr-1", "type": "sensitive_data_scanner_rule"}, {"id": "tr-2", "type": "sensitive_data_scanner_rule"}, {"id": "tr-3", "type": "sensitive_data_scanner_rule"}]}}
	}],
	"included": [
		{"id": "tr-1", "type": "sensitive_data_scanner_rule",
		 "attributes": {"rule_type": "regex_custom_rule", "name": "acct", "pattern": "acct-[0-9]+", "priority": "high", "is_enabled": true,
		   "text_replacement": {"type": "hash"}}},
		{"id": "tr-2", "type": "sensitive_data_scanner_rule",
		 "attributes": {"rule_type": "regex_standard_rule", "name": "email", "priority": "medium"},
		 "relationships": {"standard_rule": {"data": {"id": "sp-email", "type": "regex_standard_rule"}}}},
		{"id": "tr-3", "type": "sensitive_data_scanner_rule",
		 "attributes": {"rule_type": "machine_learning_standard_rule", "name": "names", "priority": "low"}}
	],
	"meta": {}
}`

func TestSdsTargetGroups(t *testing.T) {
	resp := decodeAs[datadogV2.SensitiveDataScannerTargetGroupListResponse](t, sdsTargetPayload)
	if len(resp.Data) != 1 {
		t.Fatalf("expected one group, got %d", len(resp.Data))
	}

	args := sdsTargetGroupArgs(resp.Data[0])
	if got := args["target"].Value; got != "llm_observability" {
		t.Fatalf("unexpected target %v", got)
	}
	if got := args["managementMode"].Value; got != "managed" {
		t.Fatalf("unexpected managementMode %v", got)
	}
	if got := args["subscribedRuleLabels"].Value.([]any); len(got) != 2 || got[0] != "pii" || got[1] != "credentials" {
		t.Fatalf("unexpected subscribedRuleLabels %v", got)
	}
	// An Agent Observability group has no product list or filter, which must
	// read null rather than as a group scanning nothing.
	for _, field := range []string{"productList", "filter"} {
		if v := args[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}

	rules := make([]sdsRule, 0, len(resp.Included))
	for _, item := range resp.Included {
		rules = append(rules, sdsRuleFromTarget(item))
	}
	byGroup := sdsRulesByGroup(map[string][]string{"ag-1": sdsTargetGroupRuleIds(resp.Data[0])}, rules)
	got := byGroup["ag-1"]
	if len(got) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(got))
	}

	custom := sdsRuleArgs(got[0])
	if v := custom["ruleType"].Value; v != "regex_custom_rule" {
		t.Fatalf("unexpected ruleType %v", v)
	}
	if v := custom["priorityLevel"].Value; v != "high" {
		t.Fatalf("unexpected priorityLevel %v", v)
	}
	if v := custom["pattern"].Value; v != "acct-[0-9]+" {
		t.Fatalf("unexpected pattern %v", v)
	}
	if v := custom["priority"].Value; v != nil {
		t.Fatalf("expected null integer priority on an Agent Observability rule, got %v", v)
	}

	standard := sdsRuleArgs(got[1])
	if v := standard["ruleType"].Value; v != "regex_standard_rule" {
		t.Fatalf("unexpected ruleType %v", v)
	}
	if got[1].standardPatternId != "sp-email" {
		t.Fatalf("expected standard rule sp-email, got %q", got[1].standardPatternId)
	}

	if v := sdsRuleArgs(got[2])["ruleType"].Value; v != "machine_learning_standard_rule" {
		t.Fatalf("unexpected ruleType %v", v)
	}
}

func TestSdsStandardPatternArgs(t *testing.T) {
	// Synthetic: one standard pattern, field names from the SDK; no target
	// showed this.
	resp := decodeAs[datadogV2.SensitiveDataScannerStandardPatternsResponseData](t, `{"data":[
		{"id": "sp-card", "type": "sensitive_data_scanner_standard_pattern",
		 "attributes": {"name": "Visa Card Scanner", "pattern": "4[0-9]{12}", "priority": 1, "tags": ["sensitive_data:credit_card"], "included_keywords": ["visa"],
		   "suppressions": {"ends_with": ["0000"]}}},
		{"id": "sp-bare", "type": "sensitive_data_scanner_standard_pattern", "attributes": {"name": "bare"}}
	]}`)
	args := sdsStandardPatternArgs(resp.Data[0])
	if got := args["priority"].Value; got != int64(1) {
		t.Fatalf("unexpected priority %v", got)
	}
	if got := args["includedKeywords"].Value.([]any); len(got) != 1 || got[0] != "visa" {
		t.Fatalf("unexpected includedKeywords %v", got)
	}
	if got := args["suppressionEndsWith"].Value.([]any); len(got) != 1 || got[0] != "0000" {
		t.Fatalf("unexpected suppressionEndsWith %v", got)
	}

	// A pattern without suppressions exempts nothing, so the lists are empty
	// and whether recommended suppressions apply is unknown.
	bare := sdsStandardPatternArgs(resp.Data[1])
	if got := bare["suppressionStartsWith"].Value.([]any); len(got) != 0 {
		t.Fatalf("expected no suppressions, got %v", got)
	}
	if v := bare["useRecommendedSuppressions"].Value; v != nil {
		t.Fatalf("expected null useRecommendedSuppressions, got %v", v)
	}
}

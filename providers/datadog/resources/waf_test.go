// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
)

func TestWafPolicyArgs(t *testing.T) {
	// Synthetic: a default policy with presets and one rule override, field
	// names from the SDK's ApplicationSecurityPolicyData; no target showed this.
	d := decodeAs[datadogV2.ApplicationSecurityPolicyData](t, `{
		"id": "pol-1", "type": "policy",
		"attributes": {
			"name": "Default", "description": "applies everywhere", "isDefault": true, "version": 0,
			"protectionPresets": ["attack-tools", "rasp"],
			"rules": [{"id": "crs-913-110", "enabled": true, "blocking": false}],
			"scope": [{"env": "prod", "service": "web"}]
		},
		"meta": {"added_at": "2026-01-02T03:04:05Z", "added_by": "a@example.com", "modified_by": "b@example.com"}
	}`)
	args, meta := wafPolicyArgs(d)
	if got := args["isDefault"].Value; got != true {
		t.Fatalf("expected isDefault true, got %v", got)
	}
	if got := args["version"].Value; got != int64(0) {
		t.Fatalf("expected version 0, got %v", got)
	}
	if got := args["protectionPresets"].Value.([]any); len(got) != 2 || got[1] != "rasp" {
		t.Fatalf("unexpected protectionPresets %v", got)
	}
	scopes := args["scopes"].Value.([]any)
	if len(scopes) != 1 || scopes[0].(map[string]any)["service"] != "web" || scopes[0].(map[string]any)["env"] != "prod" {
		t.Fatalf("unexpected scopes %v", scopes)
	}
	if created, ok := args["createdAt"].Value.(*time.Time); !ok || created == nil || created.Year() != 2026 {
		t.Fatalf("unexpected createdAt %v", args["createdAt"].Value)
	}
	if v, _ := args["modifiedAt"].Value.(*time.Time); v != nil {
		t.Fatalf("expected null modifiedAt, got %v", v)
	}
	if meta.addedBy != "a@example.com" || meta.modifiedBy != "b@example.com" {
		t.Fatalf("unexpected metadata %+v", meta)
	}

	override := wafRuleOverrideArgs("pol-1", 0, d.Attributes.Rules[0])
	if override["ruleId"].Value != "crs-913-110" || override["enabled"].Value != true || override["blocking"].Value != false {
		t.Fatalf("unexpected rule override %v", override)
	}
	if v := override["extendedDataCollectionEnabled"].Value; v != nil {
		t.Fatalf("expected null extendedDataCollectionEnabled, got %v", v)
	}

	// Synthetic: a policy without attributes or metadata reads null, not as a
	// non-default policy.
	bare, _ := wafPolicyArgs(decodeAs[datadogV2.ApplicationSecurityPolicyData](t, `{"id":"pol-2","type":"policy"}`))
	for _, field := range []string{"name", "isDefault", "version", "createdAt"} {
		if v := bare[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
}

func TestWafCustomRuleArgs(t *testing.T) {
	// Synthetic: an expiring IP block that one policy turns off, field names
	// from the SDK's ApplicationSecurityWafCustomRuleData; no target showed this.
	d := decodeAs[datadogV2.ApplicationSecurityWafCustomRuleData](t, `{
		"id": "cr-1", "type": "custom_rule",
		"attributes": {
			"name": "block scanner", "enabled": true, "blocking": true,
			"tags": {"category": "attack_attempt", "type": "scanner"},
			"action": {"action": "block_request", "parameters": {"status_code": 403, "type": "json"}},
			"expire_at_seconds": 1767225600,
			"path_glob": "/admin/*",
			"conditions": [{"operator": "ip_match", "parameters": {"inputs": [{"address": "http.client_ip"}], "list": ["203.0.113.0/24"]}},
				{"operator": "match_regex", "parameters": {"inputs": [{"address": "server.request.headers.no_cookies", "key_path": ["user-agent"]}], "regex": "sqlmap", "options": {"case_sensitive": false, "min_length": 3}}}],
			"transformers": ["lowercase"],
			"scope": [{"env": "prod", "service": "web"}],
			"policies": [{"policy_id": "pol-1", "enabled": false}]
		}
	}`)
	args, _, conditions := wafCustomRuleArgs(d)
	for field, want := range map[string]any{
		"category":         "attack_attempt",
		"type":             "scanner",
		"actionType":       "block_request",
		"actionStatusCode": int64(403),
		"pathGlob":         "/admin/*",
		"blocking":         true,
	} {
		if got := args[field].Value; got != want {
			t.Errorf("expected %s %v, got %v", field, want, got)
		}
	}
	// 1_767_225_600 seconds is 2026-01-01; read as milliseconds it would land in 1970.
	if expires, ok := args["expiresAt"].Value.(*time.Time); !ok || expires == nil || expires.UTC().Year() != 2026 {
		t.Fatalf("unexpected expiresAt %v", args["expiresAt"].Value)
	}
	if got := args["transformers"].Value.([]any); len(got) != 1 || got[0] != "lowercase" {
		t.Fatalf("unexpected transformers %v", got)
	}

	if len(conditions) != 2 {
		t.Fatalf("expected 2 conditions, got %d", len(conditions))
	}
	ip := wafConditionArgs("c0", conditions[0])
	if ip["operator"].Value != "ip_match" {
		t.Fatalf("unexpected operator %v", ip["operator"].Value)
	}
	if got := ip["values"].Value.([]any); len(got) != 1 || got[0] != "203.0.113.0/24" {
		t.Fatalf("unexpected values %v", got)
	}
	for _, field := range []string{"regex", "caseSensitive", "minLength"} {
		if v := ip[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
	re := wafConditionArgs("c1", conditions[1])
	if re["regex"].Value != "sqlmap" || re["caseSensitive"].Value != false || re["minLength"].Value != int64(3) {
		t.Fatalf("unexpected regex condition %v %v %v", re["regex"].Value, re["caseSensitive"].Value, re["minLength"].Value)
	}
	input := re["inputs"].Value.([]any)[0].(map[string]any)
	if input["address"] != "server.request.headers.no_cookies" || input["keyPath"].([]any)[0] != "user-agent" {
		t.Fatalf("unexpected input %v", input)
	}

	setting := wafPolicySettingArgs("cr-1", d.Attributes.Policies[0])
	if setting["enabled"].Value != false {
		t.Fatalf("expected the policy to disable the rule, got %v", setting["enabled"].Value)
	}
	// The policy keeps the rule's own blocking setting.
	if v := setting["blocking"].Value; v != nil {
		t.Fatalf("expected null blocking, got %v", v)
	}

	// Synthetic: a rule with no action and no expiry.
	bare, _, _ := wafCustomRuleArgs(decodeAs[datadogV2.ApplicationSecurityWafCustomRuleData](t, `{"id":"cr-2","type":"custom_rule","attributes":{"name":"n","enabled":true,"blocking":false,"conditions":[],"tags":{"category":"business_logic","type":"login"}}}`))
	for _, field := range []string{"actionType", "actionStatusCode", "expiresAt", "pathGlob"} {
		if v := bare[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
}

func TestWafExclusionFilterArgs(t *testing.T) {
	// Synthetic: a filter exempting one rule for an internal range, field
	// names from the SDK's ApplicationSecurityWafExclusionFilterResource; no
	// target showed this.
	d := decodeAs[datadogV2.ApplicationSecurityWafExclusionFilterResource](t, `{
		"id": "ef-1", "type": "exclusion_filter",
		"attributes": {
			"description": "scanner", "enabled": true, "path_glob": "/health",
			"ip_list": ["10.0.0.0/8"], "parameters": ["q"],
			"inputs": [{"address": "server.request.query", "key_path": ["q"]}],
			"conditions": [{"operator": "exact_match", "parameters": {"inputs": [{"address": "server.request.method"}], "list": ["GET"]}}],
			"rules_target": [{"rule_id": "cr-1", "rule_name": "block scanner"}, {"tags": {"category": "attack_attempt", "type": "lfi"}}],
			"scope": [{"service": "web"}]
		}
	}`)
	args, _, conditions, targets := wafExclusionFilterArgs(d)
	if got := args["ipList"].Value.([]any); len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("unexpected ipList %v", got)
	}
	if v := args["onMatch"].Value; v != nil {
		t.Fatalf("expected null onMatch, got %v", v)
	}
	if len(conditions) != 1 || conditions[0].operator != "exact_match" || conditions[0].values[0] != "GET" {
		t.Fatalf("unexpected conditions %+v", conditions)
	}
	scope := args["scopes"].Value.([]any)[0].(map[string]any)
	if scope["service"] != "web" || scope["env"] != "" {
		t.Fatalf("unexpected scope %v", scope)
	}

	if len(targets) != 2 {
		t.Fatalf("expected 2 rule targets, got %d", len(targets))
	}
	byId := wafRulesTargetArgs("ef-1", 0, targets[0])
	if byId["ruleId"].Value != "cr-1" || byId["tagCategory"].Value != nil {
		t.Fatalf("unexpected rule target %v %v", byId["ruleId"].Value, byId["tagCategory"].Value)
	}
	byTag := wafRulesTargetArgs("ef-1", 1, targets[1])
	if byTag["ruleId"].Value != nil || byTag["tagCategory"].Value != "attack_attempt" || byTag["tagType"].Value != "lfi" {
		t.Fatalf("unexpected tag target %v %v %v", byTag["ruleId"].Value, byTag["tagCategory"].Value, byTag["tagType"].Value)
	}
	if byId["__id"].Value == byTag["__id"].Value {
		t.Fatalf("expected distinct target ids, both %v", byId["__id"].Value)
	}

	// Synthetic: a monitor filter matching only IPs.
	monitor, _, _, _ := wafExclusionFilterArgs(decodeAs[datadogV2.ApplicationSecurityWafExclusionFilterResource](t, `{"id":"ef-2","type":"exclusion_filter","attributes":{"enabled":true,"ip_list":["198.51.100.7"],"on_match":"monitor"}}`))
	if got := monitor["onMatch"].Value; got != "monitor" {
		t.Fatalf("unexpected onMatch %v", got)
	}
	if v := monitor["pathGlob"].Value; v != nil {
		t.Fatalf("expected null pathGlob, got %v", v)
	}
}

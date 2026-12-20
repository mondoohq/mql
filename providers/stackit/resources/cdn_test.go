// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	cdn "github.com/stackitcloud/stackit-sdk-go/services/cdn/v1api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// argsContain reports whether any mapped value, rendered as text, contains
// needle. Used to prove a secret-shaped input never reaches a field.
func argsContain(args map[string]*llx.RawData, needle string) bool {
	for _, v := range args {
		if v != nil && strings.Contains(fmt.Sprintf("%v", v.Value), needle) {
			return true
		}
	}
	return false
}

const cdnHTTPDistribution = `{
  "id": "d-1", "projectId": "p-1", "status": "ACTIVE",
  "createdAt": "2026-09-01T10:00:00Z", "updatedAt": "2026-09-02T10:00:00Z",
  "domains": [{"name": "d-1.cdn.stackit.cloud", "type": "managed", "status": "ACTIVE", "certificateType": "managed"}],
  "errors": [{"en": "origin unreachable", "key": "ORIGIN_UNREACHABLE"}],
  "config": {
    "backend": {"type": "http", "originUrl": "https://origin.example.com", "originRequestHeaders": {"X-Origin-Auth": "s3cr3t-value", "Accept": "*/*"}, "geofencing": {}},
    "blockedCountries": ["RU"], "blockedIps": ["203.0.113.7"],
    "cacheConfig": {"cacheKeyHeaders": [], "queryStringVaryEnabled": false, "queryStringVaryParameters": []},
    "forwardHostHeader": true, "stripResponseCookies": false,
    "regions": ["EU", "US"],
    "tls": {"enableTls10": true, "enableTls11": false},
    "waf": {"mode": "LOG_ONLY", "type": "FREE", "enabledRuleIds": [], "disabledRuleIds": ["942100"]},
    "logSink": {"type": "otlp", "pushUrl": "https://otlp.example.com/v1/logs"},
    "monthlyLimitBytes": 1000
  }
}`

func TestCdnDistributionArgsHTTPOrigin(t *testing.T) {
	var d cdn.Distribution
	if err := json.Unmarshal([]byte(cdnHTTPDistribution), &d); err != nil {
		t.Fatalf("decoding distribution: %v", err)
	}
	args := cdnDistributionArgs(&d)

	if args["backendType"].Value != "http" || args["originUrl"].Value != "https://origin.example.com" || args["bucketUrl"].Value != "" {
		t.Fatalf("backend = %v %v %v", args["backendType"].Value, args["originUrl"].Value, args["bucketUrl"].Value)
	}
	names := args["originRequestHeaderNames"].Value.([]any)
	if len(names) != 2 || names[0] != "Accept" || names[1] != "X-Origin-Auth" {
		t.Fatalf("originRequestHeaderNames = %v", names)
	}
	if argsContain(args, "s3cr3t-value") {
		t.Fatal("an origin request header value reached the mapped fields")
	}
	if args["tls10Enabled"].Value != true || args["tls11Enabled"].Value != false {
		t.Fatalf("tls10/tls11 = %v/%v", args["tls10Enabled"].Value, args["tls11Enabled"].Value)
	}
	if args["wafMode"].Value != "LOG_ONLY" || args["wafType"].Value != "FREE" {
		t.Fatalf("waf mode/type = %v/%v", args["wafMode"].Value, args["wafType"].Value)
	}
	if args["wafParanoiaLevel"].Value != nil {
		t.Fatalf("absent paranoia level should be null, got %v", args["wafParanoiaLevel"].Value)
	}
	if got := args["wafDisabledRuleIds"].Value.([]any); len(got) != 1 || got[0] != "942100" {
		t.Fatalf("wafDisabledRuleIds = %v", got)
	}
	if args["logSinkType"].Value != "otlp" || args["logSinkPushUrl"].Value != "https://otlp.example.com/v1/logs" {
		t.Fatalf("log sink = %v %v", args["logSinkType"].Value, args["logSinkPushUrl"].Value)
	}
	if args["monthlyLimitBytes"].Value != int64(1000) {
		t.Fatalf("monthlyLimitBytes = %v", args["monthlyLimitBytes"].Value)
	}
	if got := args["regions"].Value.([]any); len(got) != 2 || got[1] != "US" {
		t.Fatalf("regions = %v", got)
	}
	if got := args["errors"].Value.([]any); len(got) != 1 || got[0] != "origin unreachable" {
		t.Fatalf("errors = %v", got)
	}
}

func TestCdnDistributionArgsBucketOrigin(t *testing.T) {
	var d cdn.Distribution
	body := strings.Replace(cdnHTTPDistribution,
		`{"type": "http", "originUrl": "https://origin.example.com", "originRequestHeaders": {"X-Origin-Auth": "s3cr3t-value", "Accept": "*/*"}, "geofencing": {}}`,
		`{"type": "bucket", "bucketUrl": "https://bucket.object.storage.eu01.onstackit.cloud", "region": "eu01"}`, 1)
	body = strings.Replace(body, `"logSink": {"type": "otlp", "pushUrl": "https://otlp.example.com/v1/logs"},`, `"waf2": null,`, 1)
	body = strings.Replace(body, `"monthlyLimitBytes": 1000`, `"defaultCacheDuration": null`, 1)
	body = strings.Replace(body, `"type": "FREE",`, `"type": "PREMIUM", "paranoiaLevel": "L3",`, 1)
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatalf("decoding distribution: %v", err)
	}
	args := cdnDistributionArgs(&d)
	if args["backendType"].Value != "bucket" || args["bucketRegion"].Value != "eu01" || args["originUrl"].Value != "" {
		t.Fatalf("backend = %v %v %v", args["backendType"].Value, args["bucketRegion"].Value, args["originUrl"].Value)
	}
	if got := args["originRequestHeaderNames"].Value.([]any); len(got) != 0 {
		t.Fatalf("bucket origin should carry no header names, got %v", got)
	}
	if args["logSinkType"].Value != "" || args["monthlyLimitBytes"].Value != nil {
		t.Fatalf("absent log sink/limit = %v/%v", args["logSinkType"].Value, args["monthlyLimitBytes"].Value)
	}
	if args["wafParanoiaLevel"].Value != "L3" {
		t.Fatalf("wafParanoiaLevel = %v", args["wafParanoiaLevel"].Value)
	}
}

func TestCdnDistributionArgsRootObjectAnd404(t *testing.T) {
	cases := []struct {
		name       string
		config     string
		rootObject any
		custom404  any
	}{
		// Synthetic: both paths set, as the API documents them.
		{"set", `"defaultRootObject": "index.html", "custom404ErrorResponse": "/404.html",`, "index.html", "/404.html"},
		// Synthetic: fields left out of the response read null, not "".
		{"absent", ``, nil, nil},
		// Synthetic: explicit JSON null reads null.
		{"explicit null", `"defaultRootObject": null, "custom404ErrorResponse": null,`, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(cdnHTTPDistribution, `"monthlyLimitBytes": 1000`, tc.config+` "monthlyLimitBytes": 1000`, 1)
			var d cdn.Distribution
			if err := json.Unmarshal([]byte(body), &d); err != nil {
				t.Fatalf("decoding distribution: %v", err)
			}
			args := cdnDistributionArgs(&d)
			if args["defaultRootObject"].Value != tc.rootObject {
				t.Fatalf("defaultRootObject = %v, want %v", args["defaultRootObject"].Value, tc.rootObject)
			}
			if args["custom404ErrorResponse"].Value != tc.custom404 {
				t.Fatalf("custom404ErrorResponse = %v, want %v", args["custom404ErrorResponse"].Value, tc.custom404)
			}
		})
	}
}

func TestListAllCdnDistributionsPaginates(t *testing.T) {
	page := func(id, next string) *cdn.ListDistributionsResponse {
		r := &cdn.ListDistributionsResponse{Distributions: []cdn.Distribution{{Id: id}}}
		if next != "" {
			r.NextPageIdentifier = &next
		}
		return r
	}
	pages := map[string]*cdn.ListDistributionsResponse{
		"":   page("a", "p2"),
		"p2": page("b", "p3"),
		"p3": page("c", ""),
	}
	got, err := listAllCdnDistributions(func(p string) (*cdn.ListDistributionsResponse, error) { return pages[p], nil })
	if err != nil || len(got) != 3 || got[2].Id != "c" {
		t.Fatalf("got %d distributions, err %v", len(got), err)
	}

	calls := 0
	stuck, err := listAllCdnDistributions(func(p string) (*cdn.ListDistributionsResponse, error) {
		calls++
		return page("x", "same"), nil
	})
	if err != nil || calls != 2 || len(stuck) != 2 {
		t.Fatalf("stuck cursor: %d calls, %d items, err %v", calls, len(stuck), err)
	}

	boom := errors.New("boom")
	if _, err := listAllCdnDistributions(func(string) (*cdn.ListDistributionsResponse, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("error not propagated: %v", err)
	}
}

// Synthetic: a PREMIUM firewall that sets every selector list; no live
// distribution showed this.
var cdnWafSelectorsDistribution = strings.Replace(cdnHTTPDistribution,
	`"waf": {"mode": "LOG_ONLY", "type": "FREE", "enabledRuleIds": [], "disabledRuleIds": ["942100"]}`,
	`"waf": {
      "mode": "ENABLED", "type": "PREMIUM",
      "enabledRuleIds": ["942100", "6f1c2a64-0000-4000-8000-000000000001"],
      "enabledRuleGroupIds": ["REQUEST-942-APPLICATION-ATTACK-SQLI"],
      "enabledRuleCollectionIds": ["@builtin/crs/request"],
      "logOnlyRuleIds": ["6f1c2a64-0000-4000-8000-000000000002", "942100"],
      "logOnlyRuleGroupIds": ["REQUEST-941-APPLICATION-ATTACK-XSS"],
      "logOnlyRuleCollectionIds": ["@builtin/crs/response"],
      "allowedHttpVersions": ["HTTP/1.1", "HTTP/2"],
      "allowedRequestContentTypes": ["application/json"]
    }`, 1)

func TestCdnDistributionArgsWafSelectors(t *testing.T) {
	if cdnWafSelectorsDistribution == cdnHTTPDistribution {
		t.Fatal("fixture substitution did not apply")
	}
	var d cdn.Distribution
	if err := json.Unmarshal([]byte(cdnWafSelectorsDistribution), &d); err != nil {
		t.Fatalf("decoding distribution: %v", err)
	}
	args := cdnDistributionArgs(&d)
	want := map[string][]any{
		"wafEnabledRuleIds":             {"942100", "6f1c2a64-0000-4000-8000-000000000001"},
		"wafEnabledRuleGroupIds":        {"REQUEST-942-APPLICATION-ATTACK-SQLI"},
		"wafEnabledRuleCollectionIds":   {"@builtin/crs/request"},
		"wafLogOnlyRuleIds":             {"6f1c2a64-0000-4000-8000-000000000002", "942100"},
		"wafLogOnlyRuleGroupIds":        {"REQUEST-941-APPLICATION-ATTACK-XSS"},
		"wafLogOnlyRuleCollectionIds":   {"@builtin/crs/response"},
		"wafAllowedHttpVersions":        {"HTTP/1.1", "HTTP/2"},
		"wafAllowedRequestContentTypes": {"application/json"},
	}
	for field, w := range want {
		got, ok := args[field].Value.([]any)
		if !ok || fmt.Sprint(got) != fmt.Sprint(w) {
			t.Errorf("%s = %v, want %v", field, args[field].Value, w)
		}
	}

	cfg := d.GetConfig()
	waf := cfg.GetWaf()
	ids := boundWafRuleIDs(&waf)
	if fmt.Sprint(ids) != fmt.Sprint([]string{"942100", "6f1c2a64-0000-4000-8000-000000000001", "6f1c2a64-0000-4000-8000-000000000002"}) {
		t.Errorf("boundWafRuleIDs = %v, want enabled then log-only, deduplicated", ids)
	}
}

func TestCdnDistributionArgsWafSelectorsAbsent(t *testing.T) {
	var d cdn.Distribution
	if err := json.Unmarshal([]byte(cdnHTTPDistribution), &d); err != nil {
		t.Fatalf("decoding distribution: %v", err)
	}
	args := cdnDistributionArgs(&d)
	for _, field := range []string{"wafEnabledRuleGroupIds", "wafLogOnlyRuleCollectionIds", "wafAllowedHttpVersions", "wafAllowedRequestContentTypes"} {
		if got, ok := args[field].Value.([]any); !ok || len(got) != 0 {
			t.Errorf("%s = %v, want an empty list", field, args[field].Value)
		}
	}
	if ids := boundWafRuleIDs(nil); ids != nil {
		t.Errorf("boundWafRuleIDs(nil) = %v, want nil", ids)
	}
}

// Synthetic: one rule per variable shape (simple, predefined header, custom
// header), built from the cdn v1api model; no live project showed this.
const cdnWafCustomRules = `{"customRules": [{
  "id": "6f1c2a64-0000-4000-8000-000000000001", "name": "block-curl", "projectId": "p-1",
  "createdAt": "2026-10-01T10:00:00Z", "updatedAt": "2026-10-02T10:00:00Z",
  "transformations": ["LOWERCASE", "URL_DECODE"],
  "conditions": [
    {"operator": "CONTAINS", "value": "curl", "variable": {"requestHeader": {"predefined": "USER_AGENT"}}},
    {"operator": "EQUALS", "value": "1", "variable": {"requestHeader": {"custom": "X-Debug"}}},
    {"operator": "MATCH_IP", "value": "203.0.113.7", "variable": {"simple": "REMOTE_ADDR"}}
  ]
}]}`

func TestWafCustomRuleDecode(t *testing.T) {
	var resp cdn.ListWafCustomRulesResponse
	if err := json.Unmarshal([]byte(cdnWafCustomRules), &resp); err != nil {
		t.Fatalf("decoding rules: %v", err)
	}
	rules := resp.GetCustomRules()
	if len(rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(rules))
	}
	args := wafCustomRuleArgs(&rules[0])
	if args["id"].Value != "6f1c2a64-0000-4000-8000-000000000001" || args["name"].Value != "block-curl" {
		t.Fatalf("id/name = %v %v", args["id"].Value, args["name"].Value)
	}
	if args["description"].Value != "" {
		t.Errorf("absent description = %v, want empty", args["description"].Value)
	}
	if got := fmt.Sprint(args["transformations"].Value); got != "[LOWERCASE URL_DECODE]" {
		t.Errorf("transformations = %s", got)
	}
	if ts, ok := args["updatedAt"].Value.(*time.Time); !ok || ts.Format(time.RFC3339) != "2026-10-02T10:00:00Z" {
		t.Errorf("updatedAt = %v", args["updatedAt"].Value)
	}

	want := [][4]string{
		{"REQUEST_HEADER", "USER_AGENT", "CONTAINS", "curl"},
		{"REQUEST_HEADER", "X-Debug", "EQUALS", "1"},
		{"REMOTE_ADDR", "", "MATCH_IP", "203.0.113.7"},
	}
	conds := rules[0].GetConditions()
	if len(conds) != len(want) {
		t.Fatalf("conditions = %d, want %d", len(conds), len(want))
	}
	for i := range conds {
		c := wafCustomRuleConditionArgs(&conds[i])
		got := [4]string{c["variableType"].Value.(string), c["variableValue"].Value.(string), c["operatorType"].Value.(string), c["operatorValue"].Value.(string)}
		if got != want[i] {
			t.Errorf("condition %d = %v, want %v", i, got, want[i])
		}
	}
}

func wafRule(id string) *mqlStackitCdnWafCustomRule {
	return &mqlStackitCdnWafCustomRule{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
}

func TestSelectWafCustomRules(t *testing.T) {
	a, b := wafRule("rule-a"), wafRule("rule-b")
	rules := []any{a, b, wafRule(""), "not a resource", nil}

	got := selectWafCustomRules(rules, []string{"942100", "rule-b", "rule-a", "deleted"})
	if len(got) != 2 || got[0] != b || got[1] != a {
		t.Fatalf("selected = %v, want rule-b then rule-a", got)
	}
	if got := selectWafCustomRules(rules, nil); len(got) != 0 {
		t.Fatalf("no ids selected %v", got)
	}
}

func TestDistributionsBindingWafRule(t *testing.T) {
	d1 := &mqlStackitCdnDistribution{}
	d1.cacheWafCustomRuleIDs = []string{"942100", "rule-a"}
	d2 := &mqlStackitCdnDistribution{}
	d2.cacheWafCustomRuleIDs = []string{"rule-b"}
	dists := []any{d1, d2, "not a resource"}

	if got := distributionsBindingWafRule(dists, "rule-a"); len(got) != 1 || got[0] != d1 {
		t.Fatalf("rule-a bound by %v, want d1 only", got)
	}
	if got := distributionsBindingWafRule(dists, "rule-c"); len(got) != 0 {
		t.Fatalf("unbound rule bound by %v", got)
	}
	if got := distributionsBindingWafRule(dists, ""); len(got) != 0 {
		t.Fatalf("empty id bound by %v", got)
	}
}

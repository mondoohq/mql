// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
)

func TestMonitorNotificationRuleArgsTagFilter(t *testing.T) {
	// Synthetic: a tag-filtered rule with conditional routing, field names
	// from the SDK's MonitorNotificationRuleData; no target showed this.
	d := decodeAs[datadogV2.MonitorNotificationRuleData](t, `{
		"id": "rule-1", "type": "monitor-notification-rule",
		"attributes": {
			"name": "prod routing",
			"filter": {"tags": ["env:prod"]},
			"recipients": ["slack-ops"],
			"conditional_recipients": {"conditions": [{"scope": "team:db", "recipients": ["pagerduty-db"]}], "fallback_recipients": ["oncall@example.com"]},
			"rule_options": {"is_threaded": true},
			"bundle_config": {"duration": 300},
			"created": "2026-01-02T03:04:05Z"
		},
		"relationships": {"created_by": {"data": {"id": "user-1", "type": "users"}}}
	}`)
	args, conditions := monitorNotificationRuleArgs(d)
	if got := args["filterTags"].Value.([]any); len(got) != 1 || got[0] != "env:prod" {
		t.Fatalf("unexpected filterTags %v", got)
	}
	if v := args["filterScope"].Value; v != nil {
		t.Fatalf("expected null filterScope on a tag-filtered rule, got %v", v)
	}
	if got := args["fallbackRecipients"].Value.([]any); len(got) != 1 || got[0] != "oncall@example.com" {
		t.Fatalf("unexpected fallbackRecipients %v", got)
	}
	if got := args["isThreaded"].Value; got != true {
		t.Fatalf("expected isThreaded true, got %v", got)
	}
	if got := args["bundleDuration"].Value; got != int64(300) {
		t.Fatalf("unexpected bundleDuration %v", got)
	}
	if len(conditions) != 1 || conditions[0].Scope != "team:db" || conditions[0].Recipients[0] != "pagerduty-db" {
		t.Fatalf("unexpected conditions %+v", conditions)
	}
	if got := monitorNotificationRuleCreatorId(d); got != "user-1" {
		t.Fatalf("unexpected creator %q", got)
	}
}

func TestMonitorNotificationRuleArgsScopeFilter(t *testing.T) {
	// Synthetic: a scope-filtered rule with no options; no target showed this.
	d := decodeAs[datadogV2.MonitorNotificationRuleData](t, `{
		"id": "rule-2", "type": "monitor-notification-rule",
		"attributes": {"name": "scoped", "filter": {"scope": "service:web AND env:prod"}, "recipients": ["slack-web"]}
	}`)
	args, conditions := monitorNotificationRuleArgs(d)
	if got := args["filterScope"].Value; got != "service:web AND env:prod" {
		t.Fatalf("unexpected filterScope %v", got)
	}
	if v := args["filterTags"].Value; v != nil {
		t.Fatalf("expected null filterTags on a scope-filtered rule, got %v", v)
	}
	for _, field := range []string{"isThreaded", "bundleDuration"} {
		if v := args[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
	if len(conditions) != 0 {
		t.Fatalf("expected no conditions, got %+v", conditions)
	}
	if got := monitorNotificationRuleCreatorId(d); got != "" {
		t.Fatalf("expected no creator, got %q", got)
	}
}

func TestListMonitorNotificationRulesPaginates(t *testing.T) {
	size := int(monitorNotificationRulePageSize)
	total := size + 4
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if got := r.URL.Query().Get("per_page"); got != strconv.Itoa(size) {
			t.Errorf("expected per_page=%d, got %q", size, got)
		}
		start := page * size
		n := max(min(total-start, size), 0)
		records := make([]string, 0, n)
		for i := range n {
			records = append(records, fmt.Sprintf(`{"id":"rule-%d","type":"monitor-notification-rule","attributes":{"name":"r"}}`, start+i))
		}
		fmt.Fprintf(w, `{"data":[%s]}`, strings.Join(records, ","))
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	rules, _, err := listMonitorNotificationRules(ctx, datadogV2.NewMonitorsApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != total {
		t.Fatalf("expected %d rules, got %d", total, len(rules))
	}
}

func TestMonitorNotificationRuleArgsDynamicRecipients(t *testing.T) {
	// Synthetic: a rule routing to the owning team, field names from the
	// SDK's MonitorNotificationRuleResponseAttributes; no target showed this.
	d := decodeAs[datadogV2.MonitorNotificationRuleData](t, `{
		"id": "rule-3", "type": "monitor-notification-rule",
		"attributes": {
			"name": "team routing",
			"filter": {"tags": ["env:prod"]},
			"dynamic_recipients": {"type": "team", "channel_types": ["slack", "pagerduty"], "fallback_recipients": ["oncall@example.com"]},
			"bundle_config": {"enabled": false}
		}
	}`)
	args, _ := monitorNotificationRuleArgs(d)
	if got := args["dynamicRecipientsType"].Value; got != "team" {
		t.Fatalf("unexpected dynamicRecipientsType %v", got)
	}
	if got := args["dynamicRecipientsChannelTypes"].Value.([]any); len(got) != 2 || got[0] != "slack" || got[1] != "pagerduty" {
		t.Fatalf("unexpected dynamicRecipientsChannelTypes %v", got)
	}
	if got := args["fallbackRecipients"].Value.([]any); len(got) != 1 || got[0] != "oncall@example.com" {
		t.Fatalf("expected the dynamic fallback recipients, got %v", got)
	}
	if got := args["bundleEnabled"].Value; got != false {
		t.Fatalf("expected bundleEnabled false, got %v", got)
	}
	if v := args["bundleDuration"].Value; v != nil {
		t.Fatalf("expected null bundleDuration, got %v", v)
	}

	// Synthetic: a rule with fixed recipients has no dynamic routing.
	fixed, _ := monitorNotificationRuleArgs(decodeAs[datadogV2.MonitorNotificationRuleData](t, `{"id":"rule-4","type":"monitor-notification-rule","attributes":{"name":"fixed","recipients":["slack-ops"]}}`))
	for _, field := range []string{"dynamicRecipientsType", "dynamicRecipientsChannelTypes", "bundleEnabled"} {
		if v := fixed[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
}

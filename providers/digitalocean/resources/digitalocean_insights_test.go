// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func decodeChannel(t *testing.T, raw string) map[string]any {
	t.Helper()
	var c godo.NotificationChannel
	require.NoError(t, json.Unmarshal([]byte(raw), &c))
	args, err := notificationChannelArgs(&c)
	require.NoError(t, err)
	out := map[string]any{}
	for k, v := range args {
		out[k] = v.Value
	}
	return out
}

// Synthetic: a webhook channel in the shape of godo's NotificationChannel JSON, whose URL carries a token in its path; no live account was checked.
func TestNotificationChannelArgsWebhook(t *testing.T) {
	got := decodeChannel(t, `{
		"id":"ch-1","name":"pager","channel_type":"CHANNEL_TYPE_WEBHOOK",
		"webhook":{"url":"HTTPS://hooks.example.com/T0K3N/alert","bearer_token":{"token":"****"},"signature":{"secret":"****"},"headers":{"X-Api-Key":"hdr-secret"}},
		"usage":{"rule_count":3}
	}`)
	assert.Equal(t, "https", got["webhookScheme"])
	assert.Equal(t, true, got["webhookHasSignature"])
	assert.Equal(t, true, got["webhookHasAuth"])
	assert.Equal(t, int64(3), got["ruleCount"])
	assert.Equal(t, []any{}, got["emailTo"])

	raw, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "T0K3N")
	assert.NotContains(t, string(raw), "hdr-secret")
}

// Synthetic: a webhook with neither signing nor authentication, over plain http; no live account was checked.
func TestNotificationChannelArgsUnauthenticatedWebhook(t *testing.T) {
	got := decodeChannel(t, `{"id":"ch-2","channel_type":"CHANNEL_TYPE_WEBHOOK","webhook":{"url":"http://hooks.example.com/x"}}`)
	assert.Equal(t, "http", got["webhookScheme"])
	assert.Equal(t, false, got["webhookHasSignature"])
	assert.Equal(t, false, got["webhookHasAuth"])
	assert.Nil(t, got["ruleCount"], "no usage block is null, not zero rules")
}

// Synthetic: email and Slack channels; the Slack webhook URL never surfaces and webhook fields stay null; no live account was checked.
func TestNotificationChannelArgsEmailAndSlack(t *testing.T) {
	email := decodeChannel(t, `{"id":"ch-3","channel_type":"CHANNEL_TYPE_EMAIL","email":{"to":"a@example.com, b@example.com;c@example.com"}}`)
	assert.Equal(t, []any{"a@example.com", "b@example.com", "c@example.com"}, email["emailTo"])
	assert.Nil(t, email["webhookHasSignature"])
	assert.Nil(t, email["webhookHasAuth"])
	assert.Equal(t, "", email["webhookScheme"])

	slack := decodeChannel(t, `{"id":"ch-4","channel_type":"CHANNEL_TYPE_SLACK","slack":{"webhook_url":"https://hooks.slack.com/services/T/B/SLACKSECRET","channel":"#ops"}}`)
	assert.Equal(t, "#ops", slack["slackChannel"])
	raw, err := json.Marshal(slack)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "SLACKSECRET")
}

// Synthetic: bindings as godo's AlertRuleSpec decodes them; no live account was checked.
func TestAlertRuleChannelIDs(t *testing.T) {
	var rule godo.AlertRule
	require.NoError(t, json.Unmarshal([]byte(`{"id":"r1","spec":{"name":"cpu","notification_channels":[
		{"notification_channel_id":"ch-1"},{"notification_channel_id":""},{"notification_channel_id":"ch-2"},{"notification_channel_id":"ch-1"}
	]}}`), &rule))
	assert.Equal(t, []string{"ch-1", "ch-2"}, alertRuleChannelIDs(&rule))

	// Synthetic: a rule without bindings notifies nobody.
	assert.Empty(t, alertRuleChannelIDs(&godo.AlertRule{}))
}

// Synthetic: the alert rule endpoint takes its own options type, so the page must be carried into it; no live account was checked.
func TestListInsightsAlertRulesFollowsPages(t *testing.T) {
	var pages []string
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		pages = append(pages, page)
		w.Header().Set("Content-Type", "application/json")
		if page == "" || page == "1" {
			fmt.Fprint(w, `{"alert_rules":[{"id":"r1","spec":{"name":"cpu"}}],"links":{"pages":{"next":"https://api.digitalocean.com/v2/insights/alert-rules?page=2","last":"https://api.digitalocean.com/v2/insights/alert-rules?page=2"}},"meta":{"total":2}}`)
			return
		}
		fmt.Fprint(w, `{"alert_rules":[{"id":"r2","spec":{"name":"mem"}}],"links":{"pages":{"prev":"https://api.digitalocean.com/v2/insights/alert-rules?page=1"}},"meta":{"total":2}}`)
	})
	rules, err := listInsightsAlertRules(context.Background(), client.Insights)
	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.Equal(t, "r2", rules[1].ID)
	assert.Equal(t, "2", pages[1])
}

// Synthetic: an alert rule resolves its channels from the channel listing and skips a deleted one; no live account was checked.
func TestAlertRuleChannelsResolve(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/insights/notification-channels": {200, `{"notification_channels":[{"id":"ch-1","name":"pager","channel_type":"CHANNEL_TYPE_EMAIL"}],"links":{},"meta":{"total":1}}`},
	})
	r := &mqlDigitaloceanInsightsAlertRule{MqlRuntime: rt}
	r.cacheChannelIDs = []string{"ch-1", "ch-deleted"}
	out, err := r.channels()
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, "pager", out[0].(*mqlDigitaloceanInsightsNotificationChannel).Name.Data)
}

func decodeInsightsResource(t *testing.T, raw string) map[string]any {
	t.Helper()
	var res godo.InsightsResource
	require.NoError(t, json.Unmarshal([]byte(raw), &res))
	args, err := insightsResourceArgs(&res)
	require.NoError(t, err)
	out := map[string]any{}
	for k, v := range args {
		out[k] = v.Value
	}
	return out
}

// Synthetic: an enablement in the shape of the OpenAPI spec's enablement_resource example, with logs turned off and traces never recorded; no live account was checked.
func TestInsightsResourceArgs(t *testing.T) {
	got := decodeInsightsResource(t, `{
		"resource_urn":"do:droplet:12345","product_type":"droplet","region":"nyc3",
		"metrics":{"enabled":true,"effective_at":"2026-10-01T12:00:00Z"},
		"logs":{"enabled":false,"effective_at":"2026-10-02T08:30:00Z"}
	}`)
	assert.Equal(t, "do:droplet:12345", got["resourceUrn"])
	assert.Equal(t, "droplet", got["productType"])
	assert.Equal(t, "nyc3", got["region"])
	assert.Equal(t, true, got["metricsEnabled"])
	assert.Equal(t, time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), *got["metricsChangedAt"].(*time.Time))
	assert.Equal(t, false, got["logsEnabled"], "an explicit disable is false, not null")
	assert.Equal(t, time.Date(2026, 10, 2, 8, 30, 0, 0, time.UTC), *got["logsChangedAt"].(*time.Time))
	assert.Nil(t, got["tracesEnabled"], "a signal never recorded is null")
	assert.Nil(t, got["tracesChangedAt"])
}

// Synthetic: the resources endpoint reports its total in the body and sets no links, so the walk must request page 2 itself; no live account was checked.
func TestListInsightsResourcesFollowsBodyTotal(t *testing.T) {
	var pages []string
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v2/insights/resources", r.URL.Path)
		page := r.URL.Query().Get("pagination.page")
		pages = append(pages, page)
		w.Header().Set("Content-Type", "application/json")
		if page == "1" {
			fmt.Fprint(w, `{"resources":[{"resource_urn":"do:droplet:1","product_type":"droplet"}],"pagination":{"page":1,"pages":2,"per_page":1,"total":2}}`)
			return
		}
		fmt.Fprint(w, `{"resources":[{"resource_urn":"do:kubernetes:k1","product_type":"kubernetes"}],"pagination":{"page":2,"pages":2,"per_page":1,"total":2}}`)
	})
	got, err := listInsightsResources(context.Background(), client.Insights)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "do:kubernetes:k1", got[1].ResourceURN)
	assert.Equal(t, []string{"1", "2"}, pages)
}

// Synthetic: an instance fired between two page reads shifts onto page 2 as well, as the spec warns; it is reported once; no live account was checked.
func TestListInsightsAlertInstancesDropsShiftedRepeats(t *testing.T) {
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v2/insights/alert-instances", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if p := r.URL.Query().Get("page"); p == "" || p == "1" {
			fmt.Fprint(w, `{"alert_instances":[{"id":"a1"},{"id":"a2"}],"links":{"pages":{"next":"https://api.digitalocean.com/v2/insights/alert-instances?page=2","last":"https://api.digitalocean.com/v2/insights/alert-instances?page=2"}},"meta":{"total":3}}`)
			return
		}
		fmt.Fprint(w, `{"alert_instances":[{"id":"a2"},{"id":"a3"}],"links":{"pages":{"prev":"https://api.digitalocean.com/v2/insights/alert-instances?page=1"}},"meta":{"total":3}}`)
	})
	got, err := listInsightsAlertInstances(context.Background(), client.Insights)
	require.NoError(t, err)
	ids := []string{}
	for _, a := range got {
		ids = append(ids, a.ID)
	}
	assert.Equal(t, []string{"a1", "a2", "a3"}, ids)
}

// Synthetic: an active and a resolved instance in the shape of the OpenAPI spec's alert_instance schema; no live account was checked.
func TestAlertInstanceArgs(t *testing.T) {
	decode := func(raw string) map[string]any {
		var a godo.AlertInstance
		require.NoError(t, json.Unmarshal([]byte(raw), &a))
		args, err := alertInstanceArgs(&a)
		require.NoError(t, err)
		out := map[string]any{}
		for k, v := range args {
			out[k] = v.Value
		}
		return out
	}
	active := decode(`{"id":"a1","rule_id":"r1","severity":"critical","status":"active","resource_urn":"do:droplet:12345","value":87.5,
		"triggered_at":"2026-09-03T10:15:00Z","last_triggered_at":"2026-09-03T10:20:00Z"}`)
	assert.Equal(t, "critical", active["severity"])
	assert.Equal(t, "active", active["status"])
	assert.Equal(t, 87.5, active["value"])
	assert.Equal(t, time.Date(2026, 9, 3, 10, 20, 0, 0, time.UTC), *active["lastTriggeredAt"].(*time.Time))
	assert.Nil(t, active["resolvedAt"], "an active instance has no resolution time")
	assert.Nil(t, active["lastNotifiedAt"])

	resolved := decode(`{"id":"a2","rule_id":"r1","severity":"warning","status":"resolved","value":1,
		"triggered_at":"2026-09-01T00:00:00Z","last_triggered_at":"2026-09-01T00:00:00Z",
		"resolved_at":"2026-09-01T01:00:00Z","last_notified_at":"2026-09-01T00:05:00Z"}`)
	assert.Equal(t, time.Date(2026, 9, 1, 1, 0, 0, 0, time.UTC), *resolved["resolvedAt"].(*time.Time))
	assert.Equal(t, time.Date(2026, 9, 1, 0, 5, 0, 0, time.UTC), *resolved["lastNotifiedAt"].(*time.Time))
	assert.Equal(t, "", resolved["resourceUrn"])
}

// Synthetic: an alert instance resolves its rule from the rule listing, and a deleted rule reads null; no live account was checked.
func TestAlertInstanceRuleResolves(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/insights/alert-rules": {200, `{"alert_rules":[{"id":"r1","spec":{"name":"cpu"}}],"links":{},"meta":{"total":1}}`},
	})
	r := &mqlDigitaloceanInsightsAlertInstance{MqlRuntime: rt}
	r.cacheRuleID = "r1"
	rule, err := r.rule()
	require.NoError(t, err)
	require.NotNil(t, rule)
	assert.Equal(t, "cpu", rule.Name.Data)

	gone := &mqlDigitaloceanInsightsAlertInstance{MqlRuntime: rt}
	gone.cacheRuleID = "r-deleted"
	rule, err = gone.rule()
	require.NoError(t, err)
	assert.Nil(t, rule)
	assert.True(t, gone.Rule.IsNull())
}

// Synthetic: a URN of another product type reads null on every typed accessor without listing anything; no live account was checked.
func TestInsightsResourceURNOfOtherKindIsNull(t *testing.T) {
	rt := statusRuntime(t, map[string]route{})
	r := &mqlDigitaloceanInsightsResource{MqlRuntime: rt}
	r.ResourceUrn = plugin.TValue[string]{Data: "do:app:abc", State: plugin.StateIsSet}
	d, err := r.droplet()
	require.NoError(t, err)
	assert.Nil(t, d)
	assert.True(t, r.Droplet.IsNull())
	db, err := r.database()
	require.NoError(t, err)
	assert.Nil(t, db)
	assert.True(t, r.Database.IsNull())
	k, err := r.kubernetesCluster()
	require.NoError(t, err)
	assert.Nil(t, k)
	assert.True(t, r.KubernetesCluster.IsNull())
}

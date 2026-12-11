// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestHealthAlertRuleArgsErrorRate(t *testing.T) {
	// Synthetic: an error_rate rule in the shape of the SDK's HealthAlertRule,
	// filtered to one project and model; no organization with health alert
	// rules was available.
	rule := decodeJSON[openai.HealthAlertRule](t, `{
		"object": "health.alert_rule",
		"id": "har_0001",
		"organization_id": "org-abc",
		"name": "5xx spike",
		"enabled": true,
		"condition": {"type": "error_rate", "threshold": 0.05, "window_seconds": 300, "status_class": "5xx", "status_codes": [502, 503]},
		"filters": {"models": ["gpt-5"], "project_ids": ["proj_abc"], "service_tiers": ["priority"], "observability_tags": ["checkout"]},
		"notifications": {
			"email": {"enabled": true, "addresses": ["oncall@example.com"], "org_owners": false, "project_owners": true},
			"webhook": {"enabled": false}
		},
		"created_at": 1730419200,
		"updated_at": 1730505600,
		"version": 3
	}`)
	args := healthAlertRuleArgs(rule)

	assert.Equal(t, "har_0001", args["__id"].Value)
	assert.Equal(t, "5xx spike", args["name"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "error_rate", args["conditionType"].Value)
	assert.Equal(t, 0.05, args["conditionThreshold"].Value)
	assert.Equal(t, int64(300), args["conditionWindowSeconds"].Value)
	assert.Equal(t, "5xx", args["conditionStatusClass"].Value)
	assert.Equal(t, []any{int64(502), int64(503)}, args["conditionStatusCodes"].Value)
	assertNullFields(t, args, "conditionMetric", "conditionConsecutiveMinutes", "conditionSourceTier")

	assert.Equal(t, []any{"gpt-5"}, args["filterModelIds"].Value)
	assert.Equal(t, []any{"priority"}, args["filterServiceTiers"].Value)
	assert.Equal(t, []any{"checkout"}, args["filterObservabilityTags"].Value)

	assert.Equal(t, true, args["emailNotificationsEnabled"].Value)
	assert.Equal(t, []any{"oncall@example.com"}, args["emailNotificationAddresses"].Value)
	assert.Equal(t, false, args["emailNotifiesOrganizationOwners"].Value)
	assert.Equal(t, true, args["emailNotifiesProjectOwners"].Value)
	assert.Equal(t, false, args["webhookNotificationsEnabled"].Value)
	assert.Equal(t, int64(1730419200), timeValue(t, args, "createdAt").Unix())
	assert.Equal(t, int64(1730505600), timeValue(t, args, "updatedAt").Unix())
	assert.Equal(t, int64(3), args["version"].Value)
}

func TestHealthAlertRuleArgsRateLimitUtilization(t *testing.T) {
	// Synthetic: a rate_limit_utilization rule with no filters and nobody to
	// notify, which is the rule an audit looks for.
	rule := decodeJSON[openai.HealthAlertRule](t, `{
		"id": "har_0002",
		"name": "tpm pressure",
		"enabled": false,
		"condition": {"type": "rate_limit_utilization", "threshold": 0.9, "metric": "tpm", "consecutive_minutes": 10},
		"filters": {"models": [], "project_ids": [], "service_tiers": [], "observability_tags": []},
		"notifications": {"email": {"enabled": false, "addresses": [], "org_owners": false, "project_owners": false}, "webhook": {"enabled": false}},
		"created_at": 1730419200,
		"updated_at": 1730419200,
		"version": 1
	}`)
	args := healthAlertRuleArgs(rule)

	assert.Equal(t, "rate_limit_utilization", args["conditionType"].Value)
	assert.Equal(t, 0.9, args["conditionThreshold"].Value)
	assert.Equal(t, "tpm", args["conditionMetric"].Value)
	assert.Equal(t, int64(10), args["conditionConsecutiveMinutes"].Value)
	assertNullFields(t, args, "conditionWindowSeconds", "conditionStatusClass", "conditionStatusCodes", "conditionSourceTier")
	assert.Equal(t, []any{}, args["filterModelIds"].Value, "an unfiltered rule is an empty list, not null")
	assert.Equal(t, []any{}, args["emailNotificationAddresses"].Value)
}

func TestHealthAlertRuleArgsServiceTierFallbackRate(t *testing.T) {
	// Synthetic: a service_tier_fallback_rate rule.
	rule := decodeJSON[openai.HealthAlertRule](t, `{
		"id": "har_0003",
		"name": "fast fallbacks",
		"enabled": true,
		"condition": {"type": "service_tier_fallback_rate", "threshold": 0.2, "source_tier": "fast"},
		"filters": {"models": [], "project_ids": [], "service_tiers": [], "observability_tags": []},
		"notifications": {"email": {"enabled": false, "addresses": [], "org_owners": true, "project_owners": false}, "webhook": {"enabled": true}}
	}`)
	args := healthAlertRuleArgs(rule)

	assert.Equal(t, "fast", args["conditionSourceTier"].Value)
	assertNullFields(t, args, "conditionWindowSeconds", "conditionStatusClass", "conditionStatusCodes",
		"conditionMetric", "conditionConsecutiveMinutes", "createdAt", "updatedAt")
	assert.Equal(t, true, args["webhookNotificationsEnabled"].Value)
	assert.Equal(t, true, args["emailNotifiesOrganizationOwners"].Value)
}

// Synthetic: a project rule list across two token pages; no organization with
// health alert rules was available.
func TestProjectHealthAlertRulesFollowsTheNextToken(t *testing.T) {
	p := &mqlOpenaiProject{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organization/projects/proj_abc/health/alert_rules", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		rule := `{"id": "%s", "name": "r", "enabled": true, "condition": {"type": "prompt_cache_hit_rate", "threshold": 0.5},
			"filters": {"models": [], "project_ids": ["proj_abc"], "service_tiers": [], "observability_tags": []},
			"notifications": {"email": {"enabled": false, "addresses": [], "org_owners": false, "project_owners": false}, "webhook": {"enabled": false}},
			"created_at": 1730419200, "updated_at": 1730419200, "version": 1}`
		if r.URL.Query().Get("page") == "" {
			_, _ = w.Write([]byte(`{"object": "list", "data": [` + fmt.Sprintf(rule, "har_1") + `], "has_more": true, "next": "tok_2"}`))
			return
		}
		assert.Equal(t, "tok_2", r.URL.Query().Get("page"))
		_, _ = w.Write([]byte(`{"object": "list", "data": [` + fmt.Sprintf(rule, "har_2") + `], "has_more": false, "next": null}`))
	})}
	p.Id = plugin.TValue[string]{Data: "proj_abc", State: plugin.StateIsSet}

	rules, err := p.healthAlertRules()
	require.NoError(t, err)
	require.Len(t, rules, 2)
	first := rules[0].(*mqlOpenaiHealthAlertRule)
	assert.Equal(t, "har_1", first.Id.Data)
	assert.Equal(t, []string{"proj_abc"}, first.cacheProjectIDs)
	assert.Equal(t, "har_2", rules[1].(*mqlOpenaiHealthAlertRule).Id.Data)
}

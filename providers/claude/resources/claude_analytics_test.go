// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestAnalyticsWindowStart(t *testing.T) {
	// Synthetic: midnight UTC seven days back, whatever the time zone.
	now := time.Date(2026, 12, 3, 22, 15, 0, 0, time.FixedZone("x", 5*3600))
	assert.Equal(t, time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC), analyticsWindowStart(now))
}

func TestAnalyticsUsageArgs(t *testing.T) {
	// Synthetic: shaped like the response example in the usage and cost
	// analytics API reference.
	item := decodeAPI[anthropic.BetaAnalyticsUsageItem](t, `{
		"starting_at": "2026-11-26T00:00:00Z",
		"ending_at": "2026-12-03T22:00:00Z",
		"group": {"product": "claude_code", "model": "claude-opus-5-5", "workspace_id": "wrkspc_01", "agent_id": null},
		"usage": {
			"uncached_input_tokens": 1284500,
			"cache_read_input_tokens": 3200000,
			"cache_creation": {"ephemeral_5m_input_tokens": 300, "ephemeral_1h_input_tokens": 40},
			"output_tokens": 891000,
			"total_tokens": 5375840,
			"requests": 128,
			"server_tool_use": {"web_search_requests": 10}
		}
	}`)
	args := analyticsUsageArgs("organization", item)
	assert.Equal(t, "claude_code", args["product"].Value)
	assert.Equal(t, "claude-opus-5-5", args["model"].Value)
	assert.Equal(t, int64(1284500), args["uncachedInputTokens"].Value)
	assert.Equal(t, int64(3200000), args["cacheReadInputTokens"].Value)
	assert.Equal(t, int64(300), args["cacheCreation5mInputTokens"].Value)
	assert.Equal(t, int64(40), args["cacheCreation1hInputTokens"].Value)
	assert.Equal(t, int64(891000), args["outputTokens"].Value)
	assert.Equal(t, int64(5375840), args["totalTokens"].Value)
	assert.Equal(t, int64(128), args["requests"].Value)
	assert.Equal(t, int64(10), args["webSearchRequests"].Value)

	// Synthetic: a row with no product, model or request count.
	bare := decodeAPI[anthropic.BetaAnalyticsUsageItem](t, `{
		"starting_at": "2026-11-26T00:00:00Z",
		"group": {"product": null, "model": null},
		"usage": {"requests": null, "total_tokens": 5}
	}`)
	args = analyticsUsageArgs("organization", bare)
	assert.Nil(t, args["product"].Value)
	assert.Nil(t, args["model"].Value)
	assert.Nil(t, args["requests"].Value)
}

func TestAnalyticsCostArgs(t *testing.T) {
	// Synthetic: a cost row.
	item := decodeAPI[anthropic.BetaAnalyticsCostItem](t, `{
		"starting_at": "2026-11-26T00:00:00Z",
		"ending_at": "2026-12-03T22:00:00Z",
		"group": {"product": "messages_api", "model": "claude-opus-5-5", "workspace_id": "wrkspc_01", "agent_id": "agent_01"},
		"cost": {"amount": "1234.5", "list_amount": "1500", "currency": "USD", "requests": 7}
	}`)
	args := analyticsCostArgs("rbac_group_01", item)
	assert.Equal(t, "1234.5", args["amount"].Value)
	assert.Equal(t, "1500", args["listAmount"].Value)
	assert.Equal(t, "USD", args["currency"].Value)
	assert.Equal(t, int64(7), args["requests"].Value)
	assert.Equal(t, "messages_api", args["product"].Value)
}

func TestAnalyticsEntryID(t *testing.T) {
	start := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	base := analyticsEntryID("usage", "organization", start, "chat", "m", "ws", "agent")
	// Synthetic: every dimension and the scope tell rows apart.
	assert.NotEqual(t, base, analyticsEntryID("usage", "rbac_group_01", start, "chat", "m", "ws", "agent"))
	assert.NotEqual(t, base, analyticsEntryID("cost", "organization", start, "chat", "m", "ws", "agent"))
	assert.NotEqual(t, base, analyticsEntryID("usage", "organization", start, "claude_code", "m", "ws", "agent"))
	assert.NotEqual(t, base, analyticsEntryID("usage", "organization", start, "chat", "m2", "ws", "agent"))
	assert.NotEqual(t, base, analyticsEntryID("usage", "organization", start, "chat", "m", "", "agent"))
	assert.NotEqual(t, base, analyticsEntryID("usage", "organization", start, "chat", "m", "ws", ""))
	assert.NotEqual(t, base, analyticsEntryID("usage", "organization", start.AddDate(0, 0, 1), "chat", "m", "ws", "agent"))
}

// actorUsageItem builds a usage row with the given group.
func actorUsageItem(t *testing.T, group string) anthropic.BetaAnalyticsUsageItem {
	t.Helper()
	return decodeAPI[anthropic.BetaAnalyticsUsageItem](t, `{
		"starting_at": "2026-11-21T00:00:00Z",
		"ending_at": "2026-12-21T10:00:00Z",
		"group": `+group+`,
		"usage": {"total_tokens": 30, "output_tokens": 20, "uncached_input_tokens": 10, "requests": 2}
	}`)
}

func TestAnalyticsActorUsageArgs(t *testing.T) {
	// Synthetic: a former member's scheduled Claude Tag usage.
	args := analyticsActorUsageArgs("id", actorUsageItem(t, `{
		"actor": {"type": "user_actor", "user_id": "user_01", "name": "A", "email_address": "a@example.com", "deleted": true},
		"product": "claude_tag", "claude_tag_category": "scheduled", "api_key_id": null, "deployment_id": null
	}`))
	assert.Equal(t, "user_actor", args["actorType"].Value)
	assert.Equal(t, "user_01", args["actorId"].Value)
	assert.Equal(t, "a@example.com", args["userEmailAddress"].Value)
	assert.Equal(t, true, args["userDeleted"].Value)
	assert.Equal(t, "scheduled", args["claudeTagCategory"].Value)
	assert.Equal(t, int64(30), args["totalTokens"].Value)
	assert.Equal(t, int64(2), args["requests"].Value)
	assert.Nil(t, args["deploymentId"].Value)
	assert.Nil(t, args["federatedSubject"].Value)

	// Synthetic: a service account's usage in a deployment's session.
	args = analyticsActorUsageArgs("id", actorUsageItem(t, `{
		"actor": {"type": "service_account_actor", "service_account_id": "svac_01"},
		"api_key_id": "apikey_01", "deployment_id": "depl_01", "product": "managed_agents_api"
	}`))
	assert.Equal(t, "svac_01", args["actorId"].Value)
	assert.Equal(t, "depl_01", args["deploymentId"].Value)
	assert.Nil(t, args["userDeleted"].Value)

	// Synthetic: usage attributed to the API key itself.
	args = analyticsActorUsageArgs("id", actorUsageItem(t, `{"actor": {"type": "api_actor", "api_key_id": "apikey_01"}, "api_key_id": "apikey_01"}`))
	assert.Equal(t, "apikey_01", args["actorId"].Value)

	// Synthetic: a federated identity has a subject and no tagged id.
	args = analyticsActorUsageArgs("id", actorUsageItem(t, `{
		"actor": {"type": "federated_actor", "subject": "serviceAccount:app@example.com", "provider": {"type": "gcp", "project_number": "1"}}
	}`))
	assert.Nil(t, args["actorId"].Value)
	assert.Equal(t, "serviceAccount:app@example.com", args["federatedSubject"].Value)
	assert.Equal(t, "gcp", args["federatedProviderType"].Value)

	// Synthetic: no attributable identity.
	args = analyticsActorUsageArgs("id", actorUsageItem(t, `{"actor": null, "product": "messages_api"}`))
	assert.Nil(t, args["actorType"].Value)
	assert.Nil(t, args["actorId"].Value)
	assert.Nil(t, args["userDeleted"].Value)
	assert.Equal(t, "messages_api", args["product"].Value)
}

func TestAnalyticsActorUsageIDs(t *testing.T) {
	// Synthetic: rows that differ in one dimension each, and two rows with a
	// null actor that agree on all of them, which the API documents as distinct
	// identities it cannot render.
	groups := []string{
		`{"actor": null, "product": "chat"}`,
		`{"actor": null, "product": "chat"}`,
		`{"actor": null, "product": "cowork"}`,
		`{"actor": null, "product": "chat", "api_key_id": "apikey_01"}`,
		`{"actor": null, "product": "chat", "deployment_id": "depl_01"}`,
		`{"actor": null, "product": "chat", "claude_tag_category": "scheduled"}`,
		`{"actor": {"type": "user_actor", "user_id": "user_01"}, "product": "chat"}`,
		`{"actor": {"type": "service_account_actor", "service_account_id": "svac_01"}, "product": "chat"}`,
		`{"actor": {"type": "api_actor", "api_key_id": "apikey_01"}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "oidc", "issuer": "https://a.example.com"}}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "oidc", "issuer": "https://b.example.com"}}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "azure", "subscription_id": "s1"}}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "azure", "subscription_id": "s2"}}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "gcp", "project_number": "1"}}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "gcp", "project_number": "2"}}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "aws", "account_id": "1"}}, "product": "chat"}`,
		`{"actor": {"type": "federated_actor", "subject": "app", "provider": {"type": "aws", "account_id": "2"}}, "product": "chat"}`,
	}
	items := make([]anthropic.BetaAnalyticsUsageItem, 0, len(groups))
	for _, g := range groups {
		items = append(items, actorUsageItem(t, g))
	}
	unique := map[string]bool{}
	for _, id := range analyticsActorUsageIDs(items) {
		unique[id] = true
	}
	assert.Len(t, unique, len(groups))

	// The ids number rows that share a key, so they stay unique even when the
	// key misses a dimension. Only the two identical null-actor rows may share one.
	keys := map[string]bool{}
	for _, item := range items {
		keys[analyticsActorUsageKey(item)] = true
	}
	assert.Len(t, keys, len(groups)-1)
}

func TestAnalyticsProjectWindow(t *testing.T) {
	// Synthetic: seven whole UTC days ending at midnight UTC today, whatever
	// the time zone.
	start, end := analyticsProjectWindow(time.Date(2026, 12, 3, 22, 15, 0, 0, time.FixedZone("x", 5*3600)))
	assert.Equal(t, time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC), start)
	assert.Equal(t, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), end)

	// Synthetic: 02:00 at UTC+5 is still the previous UTC day.
	start, end = analyticsProjectWindow(time.Date(2026, 12, 3, 2, 0, 0, 0, time.FixedZone("x", 5*3600)))
	assert.Equal(t, time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC), start)
	assert.Equal(t, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), end)
}

func TestAnalyticsProjectArgs(t *testing.T) {
	start := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

	// Synthetic: shaped after the project analytics API reference.
	item := decodeAPI[anthropic.BetaAnalyticsSessionProjectActivity](t, `{
		"project_id": "chan_01",
		"project_name": "Release notes",
		"project_status": "archived",
		"product": "claude_code",
		"created_at": "2026-10-01T09:30:00Z",
		"created_by": {"type": "user_actor", "user_id": "user_01", "email_address": "a@example.com"},
		"message_count": 42,
		"distinct_session_count": 7,
		"distinct_user_count": 3,
		"estimated_overage_spend": "1250.5",
		"attributed_list_price": "1800",
		"currency": "USD"
	}`)
	assert.Equal(t, "user_01", item.CreatedBy.UserID)
	args := analyticsProjectArgs("organization", start, end, item)
	assert.Equal(t, "chan_01", args["projectId"].Value)
	assert.Equal(t, "Release notes", args["name"].Value)
	assert.Equal(t, "archived", args["status"].Value)
	assert.Equal(t, "claude_code", args["product"].Value)
	assert.Equal(t, time.Date(2026, 10, 1, 9, 30, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, start, *args["startingAt"].Value.(*time.Time))
	assert.Equal(t, end, *args["endingAt"].Value.(*time.Time))
	assert.Equal(t, int64(42), args["messageCount"].Value)
	assert.Equal(t, int64(7), args["sessionCount"].Value)
	assert.Equal(t, int64(3), args["userCount"].Value)
	assert.Equal(t, "1250.5", args["estimatedOverageSpend"].Value)
	assert.Equal(t, "1800", args["listAmount"].Value)
	assert.Equal(t, "USD", args["currency"].Value)

	// Synthetic: a deleted, unnamed project with no creation record, no
	// distinct counts, and spend reporting off.
	bare := decodeAPI[anthropic.BetaAnalyticsSessionProjectActivity](t, `{
		"project_id": "chan_02",
		"project_name": null,
		"project_status": null,
		"created_at": null,
		"created_by": null,
		"message_count": 0,
		"distinct_session_count": null,
		"distinct_user_count": null,
		"estimated_overage_spend": null,
		"attributed_list_price": null,
		"currency": null
	}`)
	assert.Empty(t, bare.CreatedBy.UserID)
	args = analyticsProjectArgs("organization", start, end, bare)
	assert.Nil(t, args["name"].Value)
	assert.Nil(t, args["status"].Value)
	assert.Nil(t, args["product"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Nil(t, args["sessionCount"].Value)
	assert.Nil(t, args["userCount"].Value)
	assert.Nil(t, args["estimatedOverageSpend"].Value)
	assert.Nil(t, args["listAmount"].Value)
	assert.Nil(t, args["currency"].Value)
	assert.Equal(t, int64(0), args["messageCount"].Value)

	// Synthetic: the scope, the window, and the project each tell rows apart.
	id := args["__id"].Value
	assert.NotEqual(t, id, analyticsProjectArgs("rbac_group_01", start, end, bare)["__id"].Value)
	assert.NotEqual(t, id, analyticsProjectArgs("organization", start.AddDate(0, 0, 1), end, bare)["__id"].Value)
	assert.NotEqual(t, id, analyticsProjectArgs("organization", start, end, item)["__id"].Value)
}

func TestClassifyAnalyticsError(t *testing.T) {
	respond := func(status int, body string) error {
		client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
		_, err := client.Beta.Organization.Analytics.Usage.List(context.Background(),
			anthropic.BetaOrganizationAnalyticsUsageListParams{StartingAt: time.Now()})
		require.Error(t, err)
		return classifyAnalyticsError(err)
	}

	// Synthetic: the documented 400 for an organization with HIPAA readiness
	// enabled; the exact message is not documented.
	err := respond(400, `{"type":"error","error":{"type":"invalid_request_error","message":"This endpoint is not available to organizations with HIPAA readiness enabled."}}`)
	assert.True(t, errors.Is(err, llx.ErrNotApplicable))

	// Synthetic: any other 400 stays unclassified.
	err = respond(400, `{"type":"error","error":{"type":"invalid_request_error","message":"starting_at must be within the last 365 days"}}`)
	assert.False(t, errors.Is(err, llx.ErrNotApplicable))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))

	// Synthetic: a 403 is still Forbidden.
	err = respond(403, `{"type":"error","error":{"type":"permission_error","message":"missing read:analytics"}}`)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

func TestCollectReportPages(t *testing.T) {
	// Synthetic: two pages, then a stop on has_more false.
	client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organizations/analytics/usage", r.URL.Path)
		assert.Contains(t, r.Header.Get("anthropic-beta"), "analytics-usage-cost-2026-08-24")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "" {
			_, _ = w.Write([]byte(`{"data":[{"group":{"product":"chat"}}],"has_more":true,"next_page":"p2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"group":{"product":"claude_code"}}],"has_more":false,"next_page":null}`))
	})
	items, err := collectReportPages(client.Beta.Organization.Analytics.Usage.List(context.Background(),
		anthropic.BetaOrganizationAnalyticsUsageListParams{StartingAt: time.Now(), GroupBy: analyticsUsageGroupBy}))
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "claude_code", items[1].Group.Product)
}

func TestCollectReportPagesRejectsRepeatedCursor(t *testing.T) {
	// Synthetic: a server that hands out the same cursor forever.
	client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"group":{"product":"chat"}}],"has_more":true,"next_page":"same"}`))
	})
	_, err := collectReportPages(client.Beta.Organization.Analytics.Usage.List(context.Background(),
		anthropic.BetaOrganizationAnalyticsUsageListParams{StartingAt: time.Now()}))
	assert.True(t, errors.Is(err, llx.ErrMalformedData))
}

func TestAnalyticsDayWindow(t *testing.T) {
	// Synthetic: 30 whole UTC days ending at midnight UTC today, whatever
	// the time zone; the per-user report needs 31 days or fewer.
	start, end := analyticsDayWindow(time.Date(2026, 12, 18, 2, 0, 0, 0, time.FixedZone("x", 5*3600)), analyticsUserWindowDays)
	assert.Equal(t, time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC), start)
	assert.Equal(t, time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), end)
	assert.LessOrEqual(t, end.Sub(start), 31*24*time.Hour)
}

func TestAnalyticsUserArgs(t *testing.T) {
	start := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	// Synthetic: shaped after the SDK's per-user activity type.
	item := decodeAPI[anthropic.AnalyticsUserActivity](t, `{
		"user": {"id": "user_01", "email_address": "a@example.com", "type": "user"},
		"last_activity_date": "2026-12-16",
		"web_search_count": 12,
		"claude_apps_tagged_request_count": 4,
		"connector_file_upload_count": 3,
		"connector_file_download_count": 9,
		"distinct_user_count": null,
		"chat_metrics": {}, "claude_code_metrics": {}, "cowork_metrics": {},
		"design_metrics": {}, "office_metrics": {}, "science_metrics": {}
	}`)
	args := analyticsUserArgs(start, end, item)
	assert.Equal(t, "a@example.com", args["emailAddress"].Value)
	assert.Equal(t, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), *args["lastActivityAt"].Value.(*time.Time))
	assert.Equal(t, int64(12), args["webSearchCount"].Value)
	assert.Equal(t, int64(4), args["taggedRequestCount"].Value)
	assert.Equal(t, int64(3), args["connectorFileUploadCount"].Value)
	assert.Equal(t, int64(9), args["connectorFileDownloadCount"].Value)

	// Synthetic: no activity in the window, a customer-managed key (connector
	// counts null) and no tags. Nulls must not read as zero.
	bare := decodeAPI[anthropic.AnalyticsUserActivity](t, `{
		"user": {"id": "user_02", "email_address": "b@example.com", "type": "user"},
		"last_activity_date": null,
		"web_search_count": 0,
		"claude_apps_tagged_request_count": null,
		"connector_file_upload_count": null,
		"connector_file_download_count": null
	}`)
	args = analyticsUserArgs(start, end, bare)
	assert.Nil(t, args["lastActivityAt"].Value)
	assert.Equal(t, int64(0), args["webSearchCount"].Value)
	assert.Nil(t, args["taggedRequestCount"].Value)
	assert.Nil(t, args["connectorFileUploadCount"].Value)
	assert.Nil(t, args["connectorFileDownloadCount"].Value)

	assert.NotEqual(t, analyticsUserArgs(start, end, item)["__id"].Value, args["__id"].Value)
}

func TestAnalyticsPluginArgs(t *testing.T) {
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	// Synthetic: a marketplace plugin the organization does not own.
	item := decodeAPI[anthropic.AnalyticsPluginActivity](t, `{
		"plugin_name": "serena",
		"plugin_id": "serena@claude-plugins-official",
		"qualified_plugin_name": "serena@claude-plugins-official",
		"organization_plugin_id": null,
		"product": "claude_code",
		"install_count": 2,
		"invocation_count": 40,
		"distinct_user_count": 5,
		"claude_code_metrics": {}, "cowork_metrics": {}
	}`)
	assert.Empty(t, item.OrganizationPluginID)
	args := analyticsPluginArgs(start, end, item)
	assert.Equal(t, "serena", args["name"].Value)
	assert.Equal(t, "serena@claude-plugins-official", args["qualifiedName"].Value)
	assert.Equal(t, "claude_code", args["product"].Value)
	assert.Equal(t, int64(2), args["installCount"].Value)
	assert.Equal(t, int64(40), args["invocationCount"].Value)
	assert.Equal(t, int64(5), args["userCount"].Value)

	// Synthetic: the same plugin in another product, and an organization
	// plugin with no qualified name, must each get their own row.
	cowork := item
	cowork.Product = "cowork"
	assert.NotEqual(t, args["__id"].Value, analyticsPluginArgs(start, end, cowork)["__id"].Value)

	own := decodeAPI[anthropic.AnalyticsPluginActivity](t, `{
		"plugin_name": "serena",
		"plugin_id": null,
		"qualified_plugin_name": null,
		"organization_plugin_id": "plugin_01",
		"product": "claude_code",
		"install_count": 1,
		"invocation_count": 1,
		"distinct_user_count": 1
	}`)
	assert.Equal(t, "plugin_01", own.OrganizationPluginID)
	ownArgs := analyticsPluginArgs(start, end, own)
	assert.Nil(t, ownArgs["qualifiedName"].Value)
	assert.NotEqual(t, args["__id"].Value, ownArgs["__id"].Value)
}

func TestAnalyticsConnectorArgs(t *testing.T) {
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	// Synthetic: shaped after the SDK's per-connector activity type.
	item := decodeAPI[anthropic.AnalyticsConnectorActivity](t, `{
		"connector_name": "mcpsrv_01",
		"connector_display_name": "Linear",
		"product": "cowork",
		"read_call_count": 30,
		"write_call_count": 7,
		"unclassified_call_count": 2,
		"distinct_user_count": 6,
		"individual_auth_distinct_user_count": 4,
		"managed_auth_distinct_user_count": 2,
		"chat_metrics": {}, "claude_code_metrics": {}, "cowork_metrics": {}, "office_metrics": {}
	}`)
	args := analyticsConnectorArgs(start, end, item)
	assert.Equal(t, "mcpsrv_01", args["name"].Value)
	assert.Equal(t, "Linear", args["displayName"].Value)
	assert.Equal(t, "cowork", args["product"].Value)
	assert.Equal(t, int64(30), args["readCallCount"].Value)
	assert.Equal(t, int64(7), args["writeCallCount"].Value)
	assert.Equal(t, int64(2), args["unclassifiedCallCount"].Value)
	assert.Equal(t, int64(6), args["userCount"].Value)
	assert.Equal(t, int64(4), args["individualAuthUserCount"].Value)
	assert.Equal(t, int64(2), args["managedAuthUserCount"].Value)

	// Synthetic: read/write split and managed-auth reporting not enabled.
	bare := decodeAPI[anthropic.AnalyticsConnectorActivity](t, `{
		"connector_name": "github",
		"connector_display_name": null,
		"product": "chat",
		"read_call_count": null,
		"write_call_count": null,
		"unclassified_call_count": null,
		"distinct_user_count": 1,
		"individual_auth_distinct_user_count": 0,
		"managed_auth_distinct_user_count": null
	}`)
	args = analyticsConnectorArgs(start, end, bare)
	assert.Nil(t, args["displayName"].Value)
	assert.Nil(t, args["readCallCount"].Value)
	assert.Nil(t, args["writeCallCount"].Value)
	assert.Nil(t, args["unclassifiedCallCount"].Value)
	assert.Nil(t, args["managedAuthUserCount"].Value)
	assert.Equal(t, int64(0), args["individualAuthUserCount"].Value)

	other := item
	other.Product = "chat"
	assert.NotEqual(t, analyticsConnectorArgs(start, end, item)["__id"].Value, analyticsConnectorArgs(start, end, other)["__id"].Value)
}

func TestAnalyticsSkillArgs(t *testing.T) {
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	// Synthetic: shaped after the SDK's per-skill activity type.
	item := decodeAPI[anthropic.AnalyticsSkillActivity](t, `{
		"skill_name": "skill_01",
		"skill_display_name": "Release notes",
		"share_status": "public",
		"plugin_id": "plugin_01",
		"invocation_count": 15,
		"distinct_user_count": 4,
		"enable_count": null,
		"estimated_overage_spend": "250",
		"attributed_list_price": "900",
		"currency": "USD",
		"chat_metrics": {}, "claude_code_metrics": {}, "cowork_metrics": {}, "office_metrics": {}
	}`)
	assert.Equal(t, "plugin_01", item.PluginID)
	args := analyticsSkillArgs(start, end, item)
	assert.Equal(t, "skill_01", args["name"].Value)
	assert.Equal(t, "Release notes", args["displayName"].Value)
	assert.Equal(t, "public", args["shareStatus"].Value)
	assert.Equal(t, int64(15), args["invocationCount"].Value)
	assert.Equal(t, int64(4), args["userCount"].Value)
	assert.Equal(t, "250", args["estimatedOverageSpend"].Value)
	assert.Equal(t, "900", args["listAmount"].Value)
	assert.Equal(t, "USD", args["currency"].Value)

	// Synthetic: a Claude Code-only skill (no share status), invocation and
	// spend reporting off.
	bare := decodeAPI[anthropic.AnalyticsSkillActivity](t, `{
		"skill_name": "skill_01",
		"skill_display_name": null,
		"share_status": null,
		"plugin_id": null,
		"invocation_count": null,
		"distinct_user_count": 1,
		"estimated_overage_spend": null,
		"attributed_list_price": null,
		"currency": null
	}`)
	bareArgs := analyticsSkillArgs(start, end, bare)
	assert.Nil(t, bareArgs["displayName"].Value)
	assert.Nil(t, bareArgs["shareStatus"].Value)
	assert.Nil(t, bareArgs["invocationCount"].Value)
	assert.Nil(t, bareArgs["estimatedOverageSpend"].Value)
	assert.Nil(t, bareArgs["currency"].Value)

	// Synthetic: the same skill name from two plugins gets two rows.
	assert.NotEqual(t, args["__id"].Value, bareArgs["__id"].Value)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/settings"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: destination configurations shaped after the notification
// destinations API's Config struct tags; no workspace was scanned. Each body
// carries the input-only secret values a misbehaving server might echo, so a
// mapping that copied them would fail.
func TestNotificationConfigDict(t *testing.T) {
	tests := []struct {
		name string
		body string
		want map[string]any
	}{
		{
			name: "email",
			body: `{"email":{"addresses":["oncall@example.com","sec@example.com"]}}`,
			want: map[string]any{"addresses": []any{"oncall@example.com", "sec@example.com"}},
		},
		{
			name: "slack",
			body: `{"slack":{"url":"https://hooks.slack.com/services/T/B/SECRET","url_set":true,"oauth_token":"xoxb-secret","oauth_token_set":true}}`,
			want: map[string]any{"urlSet": true, "channelIdSet": false, "oauthTokenSet": true},
		},
		{
			name: "microsoft teams",
			body: `{"microsoft_teams":{"url":"https://outlook.office.com/webhook/SECRET","url_set":true,"auth_secret":"s","auth_secret_set":true,"app_id_set":true}}`,
			want: map[string]any{"urlSet": true, "appIdSet": true, "authSecretSet": true, "channelUrlSet": false, "tenantIdSet": false},
		},
		{
			name: "pagerduty",
			body: `{"pagerduty":{"integration_key":"SECRET","integration_key_set":true}}`,
			want: map[string]any{"integrationKeySet": true},
		},
		{
			name: "generic webhook",
			body: `{"generic_webhook":{"url":"https://user:pw@example.com/hook","url_set":true,"password":"pw","password_set":true,"username_set":true}}`,
			want: map[string]any{"urlSet": true, "usernameSet": true, "passwordSet": true},
		},
		{
			name: "event bridge",
			body: `{"event_bridge":{"event_bus_arn":"arn:aws:events:us-east-1:000000000000:event-bus/alerts","role_arn":"arn:aws:iam::000000000000:role/publisher"}}`,
			want: map[string]any{"eventBusArn": "arn:aws:events:us-east-1:000000000000:event-bus/alerts", "roleArn": "arn:aws:iam::000000000000:role/publisher"},
		},
		{
			name: "asana with rule trigger and task creation",
			body: `{"asana":{"personal_access_token":"SECRET","personal_access_token_set":true,"rule_trigger":{"rule_trigger_gid":"11","anchor_task_gid":"22"},"task_creation":{"project_gid":"33"}}}`,
			want: map[string]any{"personalAccessTokenSet": true, "ruleTriggerGid": "11", "anchorTaskGid": "22", "projectGid": "33"},
		},
		{
			name: "service now",
			body: `{"service_now":{"url":"https://x.service-now.com/api/now/table/incident","url_set":true,"oauth_client_secret":"SECRET","oauth_client_secret_set":true,"oauth_client_id_set":true,"oauth_token_url_set":true,"table_scope":"SERVICE_NOW_TABLE_SCOPE_GLOBAL"}}`,
			want: map[string]any{"urlSet": true, "oauthTokenUrlSet": true, "oauthClientIdSet": true, "oauthClientSecretSet": true, "tableScope": "SERVICE_NOW_TABLE_SCOPE_GLOBAL"},
		},
		{
			name: "databricks app teams",
			body: `{"databricks_app_teams":{"channel_id_set":true,"team_id_set":true,"tenant_id_set":true}}`,
			want: map[string]any{"channelIdSet": true, "teamIdSet": true, "tenantIdSet": true},
		},
		{
			name: "databricks app slack",
			body: `{"databricks_app_slack":{"channel_id_set":true}}`,
			want: map[string]any{"channelIdSet": true, "teamIdSet": false},
		},
		{
			name: "no block",
			body: `{}`,
			want: map[string]any{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cfg settings.Config
			require.NoError(t, json.Unmarshal([]byte(tc.body), &cfg))
			assert.Equal(t, tc.want, notificationConfigDict(&cfg))
		})
	}
}

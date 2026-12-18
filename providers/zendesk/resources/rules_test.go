// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the List Ticket Triggers example in
// https://developer.zendesk.com/api-reference/ticketing/business-rules/triggers/
// plus a notification_webhook action shaped as in
// https://developer.zendesk.com/api-reference/ticketing/business-rules/actions/
const triggersJSON = `{
  "count": 2, "next_page": null, "previous_page": null,
  "triggers": [
    {
      "actions": [], "active": true, "conditions": {}, "created_at": "2012-09-25T22:50:26Z",
      "description": "Close and save a ticket", "id": 25, "position": 8,
      "raw_title": "Close and Save", "title": "Close and Save",
      "updated_at": "2012-09-25T22:50:26Z", "url": "http://{subdomain}.zendesk.com/api/v2/triggers/25"
    },
    {
      "actions": [
        {"field": "notification_webhook", "value": ["01EJFTSCC78X5V07NPY2MHR00M", "{\"ticket\": \"{{ticket.id}}\"}"]},
        {"field": "notification_webhook", "value": ["01GONE0000000000000000000", "{}"]}
      ],
      "active": false,
      "conditions": {
        "all": [
          {"field": "status", "operator": "less_than", "value": "solved"},
          {"field": "assignee_id", "operator": "is", "value": "296220096"}
        ],
        "any": [
          {"field": "status", "operator": "less_than", "value": "solved"},
          {"field": "custom_status_id", "operator": "includes", "value": ["1", "2"]}
        ]
      },
      "category_id": "10026", "default": false,
      "created_at": "2012-09-25T22:50:26Z", "description": "Assign a ticket with a priority tag",
      "id": 26, "position": 9, "raw_title": "{{dc.assign_priority_tag}}", "title": "Assign priority tag",
      "updated_at": "2012-09-25T22:50:26Z", "url": "http://{subdomain}.zendesk.com/api/v2/triggers/26"
    }
  ]
}`

// Synthetic: from the List Automations example in
// https://developer.zendesk.com/api-reference/ticketing/business-rules/automations/
const automationsJSON = `{
  "automations": [
    {
      "actions": [{"field": "status", "value": "open"}, {"field": "assignee_id", "value": "296220096"}],
      "active": true,
      "conditions": {
        "all": [{"field": "status", "operator": "less_than", "value": "solved"},
                {"field": "assignee_id", "operator": "is", "value": "296220096"}],
        "any": [{"field": "current_tags", "operator": "includes", "value": "hello"}]
      },
      "id": 25, "position": 8, "raw_title": "Close and Save", "title": "Close and Save"
    }
  ],
  "count": 1, "next_page": null, "previous_page": null
}`

// Synthetic: attributes from the Audit Logs reference,
// https://developer.zendesk.com/api-reference/ticketing/account-configuration/audit_logs/
const auditLogsJSON = `{
  "audit_logs": [
    {
      "action": "update", "action_label": "Updated", "actor_id": 8678530, "actor_name": "James A. Rosen",
      "change_description": "Role changed from Agent to Administrator", "created_at": "2024-03-01T10:00:00Z",
      "id": 498483, "ip_address": "209.119.38.228", "source_id": 223443, "source_label": "Johnny Agent",
      "source_type": "user", "url": "https://company.zendesk.com/api/v2/audit_logs/498483.json"
    },
    {
      "action": "create", "action_label": "Created", "actor_id": -1, "actor_name": "Zendesk",
      "change_description": "", "created_at": "2024-03-01T09:00:00Z", "id": 498482,
      "ip_address": null, "source_id": 1, "source_label": "API token", "source_type": "apitoken"
    }
  ],
  "meta": {"has_more": false}
}`

// Synthetic: notification_webhook actions as a list, a string and a duplicate.
func TestWebhookIDs(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, webhookIDs([]map[string]any{
		{"field": "notification_webhook", "value": []any{"a", "{}"}},
		{"field": "status", "value": "open"},
		{"field": "notification_webhook", "value": "b"},
		{"field": "notification_webhook", "value": []any{"a", "{}"}},
		{"field": "notification_webhook", "value": []any{}},
		{"field": "notification_webhook", "value": []any{5}},
	}))
	assert.Empty(t, webhookIDs(nil))
}

// Synthetic: the triggersJSON fixture.
func TestTriggers(t *testing.T) {
	routes := integrationRoutes()
	routes["/api/v2/triggers"] = triggersJSON
	runtime, api := newTestRuntime(t, routes)
	list := testRoot(t, runtime).GetTriggers()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	first := list.Data[0].(*mqlZendeskTrigger)
	assert.True(t, first.Active.Data)
	assert.Empty(t, first.ConditionsAll.Data)
	assert.True(t, first.CategoryId.IsNull())
	assert.True(t, first.IsDefault.IsNull())
	hooks := first.GetWebhooks()
	require.NoError(t, hooks.Error)
	assert.Empty(t, hooks.Data)

	second := list.Data[1].(*mqlZendeskTrigger)
	assert.Equal(t, "{{dc.assign_priority_tag}}", second.RawTitle.Data)
	assert.Equal(t, "10026", second.CategoryId.Data)
	assert.Equal(t, int64(9), second.Position.Data)
	require.Len(t, second.ConditionsAll.Data, 2)
	require.Len(t, second.ConditionsAny.Data, 2)
	assert.Equal(t, "assignee_id", second.ConditionsAll.Data[1].(map[string]any)["field"])
	require.Len(t, second.Actions.Data, 2)

	hooks = second.GetWebhooks()
	require.NoError(t, hooks.Error)
	require.Len(t, hooks.Data, 1, "a deleted webhook is skipped")
	assert.Equal(t, "Example Webhook", hooks.Data[0].(*mqlZendeskWebhook).Name.Data)

	// Both triggers resolved through one webhook index built from one list call.
	idx, err := webhookIndex(runtime)
	require.NoError(t, err)
	assert.Len(t, idx, 2)
	assert.Equal(t, 1, api.count("/api/v2/webhooks"))
}

// Synthetic: the automationsJSON fixture.
func TestAutomations(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"/api/v2/automations": automationsJSON})
	list := testRoot(t, runtime).GetAutomations()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	a := list.Data[0].(*mqlZendeskAutomation)
	assert.True(t, a.Active.Data)
	assert.Equal(t, int64(8), a.Position.Data)
	require.Len(t, a.ConditionsAny.Data, 1)
	assert.Equal(t, "hello", a.ConditionsAny.Data[0].(map[string]any)["value"])
	assert.True(t, a.CreatedAt.IsNull(), "absent from the list example")
	hooks := a.GetWebhooks()
	require.NoError(t, hooks.Error)
	assert.Empty(t, hooks.Data)
}

// Synthetic: a fixed scan time.
func TestAuditLogQuery(t *testing.T) {
	now := time.Date(2024, 3, 31, 12, 0, 0, 0, time.UTC)
	q := auditLogQuery(now)
	assert.Equal(t, []string{"2024-03-01T12:00:00Z", "2024-03-31T12:00:00Z"}, q["filter[created_at][]"])
	assert.Equal(t, "-created_at", q.Get("sort"))
}

// Synthetic: the auditLogsJSON fixture.
func TestAuditLog(t *testing.T) {
	routes := userRoutes()
	routes["/api/v2/audit_logs"] = auditLogsJSON
	runtime, api := newTestRuntime(t, routes)
	list := testRoot(t, runtime).GetAuditLog()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	req := api.last("/api/v2/audit_logs")
	require.NotNil(t, req)
	assert.Len(t, req.URL.Query()["filter[created_at][]"], 2, "the window is bounded")

	e := list.Data[0].(*mqlZendeskAuditLogEntry)
	assert.Equal(t, "update", e.Action.Data)
	assert.Equal(t, "user", e.SourceType.Data)
	assert.Equal(t, int64(223443), e.SourceId.Data)
	assert.Equal(t, "209.119.38.228", e.IpAddress.Data)
	actor := e.GetActor()
	require.NoError(t, actor.Error)
	assert.Equal(t, "James A. Rosen", actor.Data.Name.Data)

	system := list.Data[1].(*mqlZendeskAuditLogEntry)
	assert.True(t, system.GetActor().IsNull(), "Zendesk itself (-1) reads null")
	assert.True(t, system.IpAddress.IsNull())
	assert.Equal(t, 0, api.count("/api/v2/users/show_many"), "Zendesk itself is not looked up")
}

// Synthetic: an account whose audit log endpoint answers 404.
func TestAuditLogReadFailureIsAnError(t *testing.T) {
	runtime, _ := newTestRuntime(t, nil)
	list := testRoot(t, runtime).GetAuditLog()
	assert.Error(t, list.Error, "a plan without audit logs is an error, not an empty log")
}

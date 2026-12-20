// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strconv"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
	"go.mondoo.com/mql/types"
)

// --- triggers and automations --------------------------------------------

type ruleConditions struct {
	All []map[string]any `json:"all"`
	Any []map[string]any `json:"any"`
}

type ruleRecord struct {
	ID          int64            `json:"id"`
	Title       *string          `json:"title"`
	RawTitle    *string          `json:"raw_title"`
	Description *string          `json:"description"`
	Active      zBool            `json:"active"`
	Default     zBool            `json:"default"`
	Position    *int64           `json:"position"`
	CategoryID  *string          `json:"category_id"`
	Conditions  ruleConditions   `json:"conditions"`
	Actions     []map[string]any `json:"actions"`
	CreatedAt   zTime            `json:"created_at"`
	UpdatedAt   zTime            `json:"updated_at"`
}

// webhookIDs returns the webhooks a rule's actions notify. A
// notification_webhook action carries [webhook_id, payload] as its value.
func webhookIDs(actions []map[string]any) []string {
	seen := map[string]bool{}
	ids := []string{}
	for _, a := range actions {
		if a["field"] != "notification_webhook" {
			continue
		}
		var id string
		switch v := a["value"].(type) {
		case []any:
			if len(v) > 0 {
				id, _ = v[0].(string)
			}
		case string:
			id = v
		}
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// webhooksByID resolves webhook ids through the root's webhook list. An id
// that is no longer a webhook is skipped.
func webhooksByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	out := []any{}
	if len(ids) == 0 {
		return out, nil
	}
	byID, err := webhookIndex(runtime)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if h, ok := byID[id]; ok {
			out = append(out, h)
		}
	}
	return out, nil
}

func ruleArgs(r ruleRecord) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringData(idString(r.ID)),
		"id":            llx.IntData(r.ID),
		"title":         llx.StringDataPtr(r.Title),
		"rawTitle":      llx.StringDataPtr(r.RawTitle),
		"active":        llx.BoolDataPtr(r.Active.Ptr()),
		"isDefault":     llx.BoolDataPtr(r.Default.Ptr()),
		"position":      llx.IntDataPtr(r.Position),
		"conditionsAll": llx.ArrayData(dictSliceToAny(r.Conditions.All), types.Dict),
		"conditionsAny": llx.ArrayData(dictSliceToAny(r.Conditions.Any), types.Dict),
		"actions":       llx.ArrayData(dictSliceToAny(r.Actions), types.Dict),
		"createdAt":     llx.TimeDataPtr(r.CreatedAt.Time()),
		"updatedAt":     llx.TimeDataPtr(r.UpdatedAt.Time()),
	}
}

type mqlZendeskTriggerInternal struct {
	cacheWebhookIDs []string
}

func (r *mqlZendesk) triggers() ([]any, error) {
	list, err := connection.GetList[ruleRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/triggers", nil, "triggers", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, t := range list {
		args := ruleArgs(t)
		args["description"] = llx.StringDataPtr(t.Description)
		args["categoryId"] = llx.StringDataPtr(t.CategoryID)
		res, err := CreateResource(r.MqlRuntime, "zendesk.trigger", args)
		if err != nil {
			return nil, err
		}
		trigger := res.(*mqlZendeskTrigger)
		trigger.cacheWebhookIDs = webhookIDs(t.Actions)
		out = append(out, trigger)
	}
	return out, nil
}

func (r *mqlZendeskTrigger) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskTrigger) webhooks() ([]any, error) {
	return webhooksByID(r.MqlRuntime, r.cacheWebhookIDs)
}

type mqlZendeskAutomationInternal struct {
	cacheWebhookIDs []string
}

func (r *mqlZendesk) automations() ([]any, error) {
	list, err := connection.GetList[ruleRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/automations", nil, "automations", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, a := range list {
		res, err := CreateResource(r.MqlRuntime, "zendesk.automation", ruleArgs(a))
		if err != nil {
			return nil, err
		}
		automation := res.(*mqlZendeskAutomation)
		automation.cacheWebhookIDs = webhookIDs(a.Actions)
		out = append(out, automation)
	}
	return out, nil
}

func (r *mqlZendeskAutomation) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskAutomation) webhooks() ([]any, error) {
	return webhooksByID(r.MqlRuntime, r.cacheWebhookIDs)
}

// --- audit log -----------------------------------------------------------

const (
	auditLogWindow     = 30 * 24 * time.Hour
	auditLogMaxEntries = 10000
)

type auditLogRecord struct {
	ID                int64   `json:"id"`
	Action            *string `json:"action"`
	ActionLabel       *string `json:"action_label"`
	ActorID           *int64  `json:"actor_id"`
	ActorName         *string `json:"actor_name"`
	IPAddress         *string `json:"ip_address"`
	SourceType        *string `json:"source_type"`
	SourceID          *int64  `json:"source_id"`
	SourceLabel       *string `json:"source_label"`
	ChangeDescription *string `json:"change_description"`
	CreatedAt         zTime   `json:"created_at"`
}

type mqlZendeskAuditLogEntryInternal struct {
	cacheActorID *int64
}

// auditLogQuery filters to the window ending at now, newest first. The
// created_at filter takes the start and the end as two values.
func auditLogQuery(now time.Time) url.Values {
	q := url.Values{}
	q.Add("filter[created_at][]", now.Add(-auditLogWindow).UTC().Format(time.RFC3339))
	q.Add("filter[created_at][]", now.UTC().Format(time.RFC3339))
	q.Set("sort", "-created_at")
	return q
}

func (r *mqlZendesk) auditLog() ([]any, error) {
	// A log longer than auditLogMaxEntries is cut there; GetList logs a
	// warning with the limit.
	list, err := connection.GetList[auditLogRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/audit_logs", auditLogQuery(time.Now()), "audit_logs",
		connection.ListOptions{MaxItems: auditLogMaxEntries})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, e := range list {
		res, err := CreateResource(r.MqlRuntime, "zendesk.auditLogEntry", map[string]*llx.RawData{
			"__id":              llx.StringData(strconv.FormatInt(e.ID, 10)),
			"id":                llx.IntData(e.ID),
			"action":            llx.StringDataPtr(e.Action),
			"actionLabel":       llx.StringDataPtr(e.ActionLabel),
			"actorName":         llx.StringDataPtr(e.ActorName),
			"ipAddress":         llx.StringDataPtr(e.IPAddress),
			"sourceType":        llx.StringDataPtr(e.SourceType),
			"sourceId":          llx.IntDataPtr(e.SourceID),
			"sourceLabel":       llx.StringDataPtr(e.SourceLabel),
			"changeDescription": llx.StringDataPtr(e.ChangeDescription),
			"createdAt":         llx.TimeDataPtr(e.CreatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		entry := res.(*mqlZendeskAuditLogEntry)
		entry.cacheActorID = e.ActorID
		out = append(out, entry)
	}
	return out, nil
}

func (r *mqlZendeskAuditLogEntry) id() (string, error) {
	return idString(r.Id.Data), nil
}

// actor resolves the user behind the entry. Zendesk itself acts as -1, which
// reads null.
func (r *mqlZendeskAuditLogEntry) actor() (*mqlZendeskUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheActorID, &r.Actor)
}

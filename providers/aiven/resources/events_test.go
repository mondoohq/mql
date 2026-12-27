// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/aiven/connection"
)

// eventLogServer answers the organization event log with the page that respond
// returns, and records the request bodies.
func eventLogServer(t *testing.T, respond func(call int) string) (*connection.AivenConnection, *[]map[string]any) {
	var requests []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/v1/organization/org1/event-logs", r.URL.Path)
		var in map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		requests = append(requests, in)
		_, _ = w.Write([]byte(respond(len(requests))))
	}))
	t.Cleanup(srv.Close)
	client, err := connection.NewClient("t", srv.URL, srv.Client())
	require.NoError(t, err)
	return connection.NewTestConnection(client), &requests
}

// Synthetic: request and response shapes from
// https://api.aiven.io/doc/#tag/Organizations/operation/OrganizationEventLogsGet
func TestListOrgEventsFollowsCursor(t *testing.T) {
	conn, requests := eventLogServer(t, func(call int) string {
		if call == 1 {
			return `{"events":[{"log_entry_id":"2","event_type":"unit_create","summary":"","create_time":"2026-12-02T00:00:00Z"}],"next":"c1"}`
		}
		return `{"events":[{"log_entry_id":"1","event_type":"organization_create","summary":"","create_time":"2026-12-01T00:00:00Z"}],"next":null}`
	})
	since := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	events, err := listOrgEvents(conn, "org1", since)
	require.NoError(t, err)
	require.Len(t, events, 2)
	assert.Equal(t, "2", events[0].LogEntryId)
	assert.Equal(t, "1", events[1].LogEntryId)

	require.Len(t, *requests, 2)
	assert.Equal(t, map[string]any{"from_time": "2026-11-27T00:00:00Z", "limit": 1000.0, "order_by": "create_time:desc"}, (*requests)[0])
	// The API refuses the window and the order next to a cursor.
	assert.Equal(t, map[string]any{"cursor": "c1", "limit": 1000.0}, (*requests)[1])
}

// Synthetic: a cursor that never advances; no live account showed this.
func TestListOrgEventsStopsOnRepeatedCursor(t *testing.T) {
	conn, requests := eventLogServer(t, func(int) string { return `{"events":[],"next":"same"}` })
	_, err := listOrgEvents(conn, "org1", time.Now())
	assert.ErrorContains(t, err, "repeated a page cursor")
	assert.Len(t, *requests, 2)
}

// Synthetic: an event log longer than the documented bound; no live account
// showed this.
func TestListOrgEventsIsBounded(t *testing.T) {
	conn, requests := eventLogServer(t, func(call int) string {
		return fmt.Sprintf(`{"events":[{"log_entry_id":"%d"}],"next":"c%d"}`, call, call)
	})
	events, err := listOrgEvents(conn, "org1", time.Now())
	require.NoError(t, err)
	assert.Len(t, events, 10)
	assert.Len(t, *requests, 10)
}

func TestOrganizationEventReferences(t *testing.T) {
	routes := orgRoutes()
	routes["/v1/account"] = route{body: accountsJSON}
	routes["/v1/project"] = route{body: `{"projects":[{"project_name":"prod","organization_id":"org1"}]}`}
	routes["/v1/project/prod/service"] = route{body: `{"services":[{"service_name":"pg-main","service_type":"pg"}]}`}
	// Synthetic: from https://api.aiven.io/doc/#tag/Organizations/operation/OrganizationEventLogsGet
	routes["/v1/organization/org1/event-logs"] = route{body: `{"events":[
		{"log_entry_id":"2","event_type":"service_update","summary":"Updated pg-main","create_time":"2026-12-02T00:00:00Z",
		 "actor":"alice@example.com","actor_user_id":"u1","project_id":"prod","service_id":"pg-main","unit_id":"a2"},
		{"log_entry_id":"1","event_type":"project_delete","summary":"Deleted gone","create_time":"2026-12-01T00:00:00Z","project_id":"gone"}]}`}
	_, org := testOrganization(t, routes)

	events, err := org.events()
	require.NoError(t, err)
	require.Len(t, events, 2)
	e := events[0].(*mqlAivenOrganizationEvent)
	assert.Equal(t, "Updated pg-main", e.Description.Data)
	assert.Equal(t, 2026, e.CreatedAt.Data.Year())
	user, err := e.user()
	require.NoError(t, err)
	require.NotNil(t, user)
	assert.Equal(t, "alice@example.com", user.Email.Data)
	svc, err := e.service()
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.Equal(t, "pg-main", svc.Name.Data)
	unit, err := e.unit()
	require.NoError(t, err)
	require.NotNil(t, unit)
	assert.Equal(t, "Payments", unit.Name.Data)

	gone := events[1].(*mqlAivenOrganizationEvent)
	p, err := gone.project()
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.True(t, gone.Project.IsNull())
	assert.Equal(t, "gone", gone.ProjectName.Data, "the name outlives the project")
	_, err = gone.user()
	require.NoError(t, err)
	assert.True(t, gone.User.IsNull())
}

func TestOrganizationEventsRefused(t *testing.T) {
	routes := orgRoutes()
	// Synthetic: per https://api.aiven.io/doc/#section/Responses/Failed-responses
	routes["/v1/organization/org1/event-logs"] = route{status: 403, body: `{"message":"Forbidden","errors":[]}`}
	_, org := testOrganization(t, routes)
	_, err := org.events()
	var lerr *llx.Error
	require.ErrorAs(t, err, &lerr)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Equal(t, []string{"organization:event_logs:read"}, lerr.Permissions)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a fixed clock; the filter shape is from
// https://techdocs.akamai.com/linode-api/reference/filtering-and-sorting
func TestEventsFilter(t *testing.T) {
	f, err := eventsFilter(time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(f), &got))
	assert.Equal(t, map[string]any{"+gte": "2026-03-01T12:00:00"}, got["created"])
	assert.Equal(t, "created", got["+order_by"])
	assert.Equal(t, "desc", got["+order"])
}

// Synthetic: entity ids as the SDK decodes them (number, string, absent).
func TestEventEntityDict(t *testing.T) {
	assert.Nil(t, eventEntityDict(nil))
	// JSON numbers arrive as float64 and go back to integers.
	assert.Equal(t, int64(11111), eventEntityDict(&linodego.EventEntity{ID: float64(11111)})["id"])
	// Some entity types are keyed by a string.
	assert.Equal(t, "linode/debian13", eventEntityDict(&linodego.EventEntity{ID: "linode/debian13"})["id"])
	assert.Nil(t, eventEntityDict(&linodego.EventEntity{})["id"])
}

func TestEvents(t *testing.T) {
	runtime, _ := testRuntime(t, apiRoutes{
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-events
		"/account/events": page(`{"action":"ticket_create","created":"2018-01-01T00:01:01","duration":300.56,"entity":{"id":11111,"label":"Problem booting my Linode","type":"ticket","url":"/v4/support/tickets/11111"},"id":123,"message":"None","percent_complete":null,"rate":null,"read":false,"secondary_entity":{"id":"linode/debian13","label":"linode1234","type":"linode","url":"/v4/linode/instances/1234"},"seen":true,"status":"failed","time_remaining":null,"username":"adevi"}`),
	})
	r, err := root(runtime)
	require.NoError(t, err)

	list := r.GetEvents()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	e := list.Data[0].(*mqlLinodeEvent)
	assert.Equal(t, "ticket_create", e.Action.Data)
	assert.Equal(t, "failed", e.Status.Data)
	assert.Equal(t, "adevi", e.Username.Data)
	assert.InDelta(t, 300.56, e.Duration.Data, 0.001)
	assert.Equal(t, map[string]any{"id": int64(11111), "label": "Problem booting my Linode", "type": "ticket", "url": "/v4/support/tickets/11111"}, e.Entity.Data)
	assert.Equal(t, "linode/debian13", e.SecondaryEntity.Data.(map[string]any)["id"])
}

func TestEventsReadOnePage(t *testing.T) {
	// Synthetic: an account with more events than one page holds.
	r, calls := testRoot(t, apiRoutes{"/account/events": `{"data":[],"page":1,"pages":40,"results":20000}`})
	list := r.GetEvents()
	require.NoError(t, list.Error)
	assert.Empty(t, list.Data)
	// The response claims 40 pages; the bounded window reads only the first.
	assert.Equal(t, 1, calls.get("/account/events"))
}

// Synthetic: events by a current user, by a user deleted since, and by the
// system. Only the first resolves to a user; the others keep their username
// (or none) and a null user.
func TestEventUser(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/account/events": page(
			`{"id":1,"action":"linode_boot","status":"finished","username":"adevi"}`,
			`{"id":2,"action":"token_create","status":"notification","username":"former_admin"}`,
			`{"id":3,"action":"linode_migrate","status":"finished","username":null}`,
		),
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-users
		"/account/users": page(`{"username":"adevi","email":"adevi@example.com","restricted":false,"tfa_enabled":true,"ssh_keys":[]}`),
	})
	list := r.GetEvents()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)

	byUser := list.Data[0].(*mqlLinodeEvent).GetUser()
	require.NoError(t, byUser.Error)
	require.NotNil(t, byUser.Data)
	assert.Equal(t, "adevi@example.com", byUser.Data.Email.Data)

	deleted := list.Data[1].(*mqlLinodeEvent)
	gone := deleted.GetUser()
	require.NoError(t, gone.Error)
	assert.Nil(t, gone.Data)
	assert.True(t, gone.IsNull())
	assert.Equal(t, "former_admin", deleted.Username.Data)

	system := list.Data[2].(*mqlLinodeEvent)
	none := system.GetUser()
	require.NoError(t, none.Error)
	assert.True(t, none.IsNull())
	assert.True(t, system.Username.IsNull())

	assert.Equal(t, 1, calls.get("/account/users"), "the users are listed once for every event")
}

// Synthetic: a page below the cap and a full page; no target showed these.
func TestWarnEventsTruncated(t *testing.T) {
	assert.False(t, warnEventsTruncated(0))
	assert.False(t, warnEventsTruncated(maxEvents-1))
	assert.True(t, warnEventsTruncated(maxEvents))
}

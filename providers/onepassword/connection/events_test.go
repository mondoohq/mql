// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: the response sample of https://www.1password.dev/events-api/v3/get-started
// (diff omitted, since this provider does not read it).
const eventsPage1 = `{
  "results": [
    {
      "id": "A5K6COGVRVEJXJW3XQZGS7VAMM",
      "create_time": "2026-11-15T18:36:31Z",
      "insert_time": "2026-11-15T18:36:31.883698939Z",
      "context": {
        "account": { "id": "VZSYVT2LGHTBWBQGUJAIZVRABM", "name": "Acme" },
        "origin": "Admin Console",
        "session": { "id": "X6TARAEE2NGKFLMK5POQBZ4U2Q", "login_time": "2026-11-15T18:29:46.871840158Z" },
        "location": { "ip_address": "192.0.2.254", "region_code": "CA", "city": "Toronto", "latitude": 43.6425, "longitude": -79.387 },
        "device": { "id": "xa2p3x45d6vbk7noqnom89rxqm", "model": "149.0.7827.22", "name": "Chrome extension" },
        "client": { "name": "1Password Extension", "version": "81224010" },
        "os": { "name": "MacOSX", "version": "26.5.0" },
        "user_agent": "Mozilla/5.0"
      },
      "actor": { "type": "user", "id": "4HCGRGYCTRQFBMGVEGTABYDU2V", "name": "Wendy Appleseed", "email": "wendy@example.com" },
      "category": "vault",
      "action": "vault.access.update",
      "targets": [
        { "type": "vault", "id": "lc5fqgbrcm4plajd8mwncv2b3u",
          "vault": { "id": "lc5fqgbrcm4plajd8mwncv2b3u", "type": "U", "type_description": "user-created" } },
        { "type": "user", "id": "OYBARQG5SNEFZHGYT4NDXCHGNI",
          "user": { "id": "OYBARQG5SNEFZHGYT4NDXCHGNI", "name": "Patrick Appleseed", "email": "patrick@example.com" } }
      ],
      "correlation_id": "BENRUNBI3JCPPLFFRZTQA6XWIZ",
      "outcome": { "result": "success" }
    }
  ],
  "next_page_token": "NEXT"
}`

// Synthetic: sign-in and item usage events shaped by the v3 mapping tables of
// https://www.1password.dev/events-api/v3/data-availability (sign-in.evaluate
// with a sign-in target carrying stage; vault-item usage with a vault-item
// target). The context blocks are null, as the AuditEvent schema allows.
const eventsPage2 = `{
  "results": [
    {
      "id": "SIGNIN1", "create_time": "2026-11-20T09:00:00Z", "insert_time": "2026-11-20T09:00:01Z",
      "context": { "account": { "id": "VZSYVT2LGHTBWBQGUJAIZVRABM" }, "session": null, "device": null, "client": null, "os": null, "location": null },
      "actor": { "type": "user", "id": "4HCGRGYCTRQFBMGVEGTABYDU2V", "email": "wendy@example.com" },
      "category": "sign-in", "action": "sign-in.evaluate",
      "targets": [ { "type": "sign-in", "id": "s1", "sign_in": { "stage": "mfa" } } ],
      "outcome": { "result": "success" }
    },
    {
      "id": "SIGNIN2", "create_time": "2026-11-25T09:00:00Z",
      "actor": { "type": "user", "id": "4HCGRGYCTRQFBMGVEGTABYDU2V", "email": "wendy@example.com" },
      "category": "sign-in", "action": "sign-in.evaluate",
      "targets": [ { "type": "sign-in", "id": "s2", "sign_in": { "stage": "mfa" } } ],
      "outcome": { "result": "failure", "reason": "factor-invalid" }
    },
    {
      "id": "SIGNIN3", "create_time": "2026-11-10T09:00:00Z",
      "actor": { "type": "user", "id": "SCIMONLYUSERID", "email": "Riley@Example.com" },
      "category": "sign-in", "action": "sign-in.evaluate",
      "targets": [ { "type": "sign-in", "id": "s3", "sign_in": { "stage": "credentials" } } ],
      "outcome": { "result": "success" }
    },
    {
      "id": "USE1", "create_time": "2026-11-21T10:00:00Z",
      "actor": { "type": "user", "id": "4HCGRGYCTRQFBMGVEGTABYDU2V" },
      "category": "vault-item-usage", "action": "vault-item.concealed-field.reveal",
      "targets": [ { "type": "vault-item", "id": "2fcbqwe9ndg175zg2dzwftvkpa", "vault_item": { "id": "2fcbqwe9ndg175zg2dzwftvkpa" } } ],
      "outcome": { "result": "success" }
    }
  ]
}`

// Synthetic: the eventsPage fixtures served in two pages.
func TestListAuditEvents(t *testing.T) {
	var queries []url.Values
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v3/accounts/-/audit-events", r.URL.Path)
		queries = append(queries, r.URL.Query())
		if r.URL.Query().Get("page_token") == "NEXT" {
			_, _ = w.Write([]byte(eventsPage2))
			return
		}
		_, _ = w.Write([]byte(eventsPage1))
	})
	defer srv.Close()
	o := oauthOpts(srv)
	o.AccountID = ""
	o.EventsDays = 30
	conn := testConn(t, srv, o)

	events, err := conn.ListAuditEvents(context.Background())
	require.NoError(t, err)
	require.Len(t, events, 5)

	require.Len(t, queries, 2)
	assert.Equal(t, url.Values{
		"max_page_size": {"1000"},
		"start_time":    {"2026-10-31T12:00:00Z"},
		"end_time":      {"2026-11-30T12:00:00Z"},
	}, queries[0], "the window goes on the first request only")
	assert.Equal(t, url.Values{"page_token": {"NEXT"}}, queries[1], "the API rejects time bounds next to a page token")

	e := events[0]
	assert.Equal(t, "A5K6COGVRVEJXJW3XQZGS7VAMM", e.ID)
	assert.Equal(t, "vault.access.update", e.Action)
	assert.Equal(t, "Admin Console", e.Origin)
	assert.Equal(t, "192.0.2.254", e.IPAddress)
	assert.Equal(t, "CA", e.RegionCode)
	assert.Equal(t, "Toronto", e.City)
	assert.Equal(t, "1Password Extension", e.ClientName)
	assert.Equal(t, "81224010", e.ClientVersion)
	assert.Equal(t, "MacOSX", e.OSName)
	assert.Equal(t, "26.5.0", e.OSVersion)
	assert.Equal(t, "Chrome extension", e.DeviceName)
	assert.Equal(t, "Mozilla/5.0", e.UserAgent)
	assert.Equal(t, "Wendy Appleseed", e.ActorName)
	assert.Equal(t, "wendy@example.com", e.ActorEmail)
	assert.Equal(t, "4HCGRGYCTRQFBMGVEGTABYDU2V", e.ActorID)
	assert.Equal(t, "success", e.OutcomeResult)
	require.NotNil(t, e.InsertTime)
	assert.Equal(t, 883698939, e.InsertTime.Nanosecond())
	assert.Equal(t, "lc5fqgbrcm4plajd8mwncv2b3u", e.VaultID)
	assert.Equal(t, "", e.ItemID)
	assert.Equal(t, "", e.SignInStage)
	targets, err := e.DecodedTargets()
	require.NoError(t, err)
	require.Len(t, targets, 2)
	assert.Equal(t, "user-created", targets[0]["vault"].(map[string]any)["type_description"])
	assert.Equal(t, "OYBARQG5SNEFZHGYT4NDXCHGNI", targets[1]["id"])

	// Null context blocks leave the fields empty.
	assert.Equal(t, "", events[1].IPAddress)
	assert.Equal(t, "", events[1].ClientName)
	assert.Equal(t, "mfa", events[1].SignInStage)
	assert.Equal(t, "factor-invalid", events[2].OutcomeReason)

	assert.Equal(t, "2fcbqwe9ndg175zg2dzwftvkpa", events[4].ItemID)

	l, err := conn.AuditEvents(context.Background())
	require.NoError(t, err)
	assert.Len(t, l.OfCategory(CategorySignIn), 3)
	assert.Len(t, l.OfCategory(CategoryItemUsage), 1)
	assert.Len(t, l.OfCategory(""), 5)
	assert.Empty(t, l.OfCategory("nothing"))
	assert.False(t, l.Truncated())

	// Read once per scan.
	_, err = conn.ListAuditEvents(context.Background())
	require.NoError(t, err)
	assert.Len(t, queries, 2)
}

// Synthetic: an event without targets and one whose targets are not a list;
// no target showed these.
func TestEventDecodedTargets(t *testing.T) {
	var e AuditEvent
	require.NoError(t, json.Unmarshal([]byte(`{"id":"X","targets":[]}`), &e))
	ev := e.Compact()
	assert.Nil(t, ev.Targets, "an empty target list is not kept")
	targets, err := ev.DecodedTargets()
	require.NoError(t, err)
	assert.Empty(t, targets)

	bad := Event{ID: "Y", Targets: []byte(`{"type":"vault"}`)}
	_, err = bad.DecodedTargets()
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

// Synthetic: two pages, the first repeated as the next page token; no
// target showed this.
func TestListAuditEventsRepeatedToken(t *testing.T) {
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"id":"E"}],"next_page_token":"SAME"}`))
	})
	defer srv.Close()
	conn := testConn(t, srv, oauthOpts(srv))
	_, err := conn.ListAuditEvents(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "repeated a page token")
}

// Synthetic: an empty events response for a 120-day window.
func TestEventsWindowUsesAccountID(t *testing.T) {
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v3/accounts/"+testAccount+"/audit-events", r.URL.Path)
		_, _ = w.Write([]byte(`{"results":[]}`))
	})
	defer srv.Close()
	o := oauthOpts(srv)
	o.EventsDays = 120
	conn := testConn(t, srv, o)
	events, err := conn.ListAuditEvents(context.Background())
	require.NoError(t, err)
	assert.Empty(t, events)
	start, end := conn.EventsWindow()
	assert.Equal(t, 120*24*time.Hour, end.Sub(start))
}

// Synthetic: the clock moves between reading the events and asking for the
// window start.
func TestEventsWindowIsFixed(t *testing.T) {
	srv := serveStatus(200, `{}`, nil)
	defer srv.Close()
	conn := testConn(t, srv, Options{ScimURL: srv.URL, ScimToken: "t", EventsDays: 1})
	clock := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	conn.now = func() time.Time { return clock }
	start, end := conn.EventsWindow()
	clock = clock.Add(time.Hour)
	start2, end2 := conn.EventsWindow()
	assert.Equal(t, start, start2)
	assert.Equal(t, end, end2)
	assert.Equal(t, time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC), start)
}

func eventLogOf(t *testing.T, page string, maxKept int, extra ...Event) *EventLog {
	t.Helper()
	var resp listAuditEventsResponse
	require.NoError(t, json.Unmarshal([]byte(page), &resp))
	l := newEventLog()
	for _, e := range resp.Results {
		l.add(e.Compact(), maxKept)
	}
	for _, e := range extra {
		l.add(e, maxKept)
	}
	return l
}

// Synthetic: the eventsPage2 fixture plus a service account sign-in.
func TestLastSuccessfulSignIns(t *testing.T) {
	// Synthetic: a later successful sign-in by a service account, which must
	// not count for any user.
	late := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	sa := Event{ID: "SA", Category: CategorySignIn, Action: ActionSignInEvaluate, ActorType: "service-account",
		ActorID: "4HCGRGYCTRQFBMGVEGTABYDU2V", CreateTime: &late, OutcomeResult: OutcomeSuccess}
	s := eventLogOf(t, eventsPage2, maxKeptEvents, sa).SignIns

	// The failed attempt on 11-25 and the service account do not count.
	wendy := s.For("4HCGRGYCTRQFBMGVEGTABYDU2V", "")
	require.NotNil(t, wendy)
	assert.Equal(t, "2026-11-20", wendy.Format("2006-01-02"))

	// A user whose ID differs (read from provisioning) matches by email,
	// case-insensitively.
	riley := s.For("u2", "riley@example.com")
	require.NotNil(t, riley)
	assert.Equal(t, "2026-11-10", riley.Format("2006-01-02"))

	assert.Nil(t, s.For("nobody", "nobody@example.com"))
	assert.Nil(t, s.For("", ""))
	assert.Empty(t, newEventLog().SignIns.ByID)
}

// Synthetic: the eventsPage2 fixture.
func TestEventLogReverseLookups(t *testing.T) {
	l := eventLogOf(t, eventsPage2, maxKeptEvents)

	ids := func(events []Event) []string {
		var res []string
		for _, e := range events {
			res = append(res, e.ID)
		}
		return res
	}
	assert.Equal(t, []string{"SIGNIN1", "SIGNIN2"}, ids(l.SignInAttemptsOf("4HCGRGYCTRQFBMGVEGTABYDU2V", "")))
	// A user read from provisioning has no UUID and matches by email.
	assert.Equal(t, []string{"SIGNIN3"}, ids(l.SignInAttemptsOf("", "riley@example.com")))
	// An unknown UUID falls back to the email address.
	assert.Equal(t, []string{"SIGNIN3"}, ids(l.SignInAttemptsOf("other", "RILEY@example.com")))
	assert.Empty(t, l.SignInAttemptsOf("", ""))
	assert.Empty(t, l.SignInAttemptsOf("nobody", "nobody@example.com"))

	assert.Equal(t, []string{"USE1"}, ids(l.UsageOf("2fcbqwe9ndg175zg2dzwftvkpa")))
	assert.Empty(t, l.UsageOf("other"))
	assert.Empty(t, l.UsageOf(""))
}

// Synthetic: the eventsPage2 fixture with room for two events.
func TestEventLogCap(t *testing.T) {
	l := eventLogOf(t, eventsPage2, 2)
	assert.True(t, l.Truncated())
	assert.Equal(t, 4, l.Total)
	assert.Len(t, l.Events, 2)
	// Riley's sign-in is past the cap: not listed, but still counted as the
	// last sign-in.
	assert.Empty(t, l.SignInAttemptsOf("SCIMONLYUSERID", ""))
	assert.NotNil(t, l.SignIns.For("SCIMONLYUSERID", ""))
	assert.Empty(t, l.UsageOf("2fcbqwe9ndg175zg2dzwftvkpa"))
}

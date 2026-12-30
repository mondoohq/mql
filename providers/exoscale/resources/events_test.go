// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a fixed clock in a zone east of UTC; no organization was read.
func TestEventsWindow(t *testing.T) {
	now := time.Date(2026, 3, 31, 14, 30, 0, 0, time.FixedZone("CEST", 2*60*60))
	from, to := eventsWindow(now)
	assert.Equal(t, "2026-03-24T12:30:00Z", from.Format(time.RFC3339))
	assert.Equal(t, "2026-03-31T12:30:00Z", to.Format(time.RFC3339))
}

func eventAt(id string, minute int) v3.Event {
	return v3.Event{RequestID: id, Timestamp: time.Date(2026, 3, 31, 12, minute, 0, 0, time.UTC)}
}

func requestIDs(events []v3.Event) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.RequestID
	}
	return out
}

// Synthetic: events in an order the API is not known to send; no
// organization was read.
func TestNewestEvents(t *testing.T) {
	in := []v3.Event{eventAt("b", 2), eventAt("d", 4), eventAt("a", 1), eventAt("c", 3)}

	t.Run("under the limit, newest first", func(t *testing.T) {
		assert.Equal(t, []string{"d", "c", "b", "a"}, requestIDs(newestEvents(in, 10)))
	})
	t.Run("at the limit nothing is dropped", func(t *testing.T) {
		assert.Equal(t, []string{"d", "c", "b", "a"}, requestIDs(newestEvents(in, 4)))
	})
	t.Run("over the limit the oldest are dropped", func(t *testing.T) {
		assert.Equal(t, []string{"d", "c"}, requestIDs(newestEvents(in, 2)))
	})
	t.Run("the input keeps its order", func(t *testing.T) {
		newestEvents(in, 2)
		assert.Equal(t, []string{"b", "d", "a", "c"}, requestIDs(in))
	})
	t.Run("no events", func(t *testing.T) {
		assert.Empty(t, newestEvents(nil, 2))
	})
}

// Synthetic: events that repeat a request id and time, and events without a
// request id; no organization showed either.
func TestEventKeys(t *testing.T) {
	keys := eventKeys([]v3.Event{eventAt("a", 1), eventAt("a", 1), eventAt("a", 2), eventAt("", 3), eventAt("", 3)})
	assert.Equal(t, []string{
		"2026-03-31T12:01:00Z/a",
		"2026-03-31T12:01:00Z/a#1",
		"2026-03-31T12:02:00Z/a",
		"2026-03-31T12:03:00Z/",
		"2026-03-31T12:03:00Z/#1",
	}, keys)
}

// Synthetic: a record written from the field names of the API's Event
// schema, with a user, an API key and a role; no organization was read.
func TestEventArgs(t *testing.T) {
	var e v3.Event
	require.NoError(t, json.Unmarshal([]byte(`{
		"request-id": "5a1b6c1e-0000-4000-8000-000000000001",
		"timestamp": "2026-03-31T12:00:00.123Z",
		"handler": "example-handler",
		"message": "example message",
		"status": 204,
		"uri": "/v2/security-group/5a1b6c1e-0000-4000-8000-000000000002/rules/5a1b6c1e-0000-4000-8000-000000000003?example=value",
		"source-ip": "2001:db8::10",
		"zone": "ch-gva-2",
		"elapsed-ms": 42,
		"body-params": {"name": "example"},
		"get-params": {"example": "value"},
		"path-params": {"id": "5a1b6c1e-0000-4000-8000-000000000002"},
		"iam-user": {"id": "5a1b6c1e-0000-4000-8000-000000000004", "email": "admin@example.com"},
		"iam-api-key": {"key": "example-key-id", "name": "example-key"},
		"iam-role": {"id": "5a1b6c1e-0000-4000-8000-000000000005", "name": "example-role"}
	}`), &e))

	args := eventArgs(e)
	assert.Equal(t, "5a1b6c1e-0000-4000-8000-000000000001", args["requestId"].Value)
	assert.Equal(t, time.Date(2026, 3, 31, 12, 0, 0, 123000000, time.UTC), *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, "example-handler", args["handler"].Value)
	assert.Equal(t, "example message", args["message"].Value)
	assert.Equal(t, int64(204), args["statusCode"].Value)
	assert.Equal(t, "/v2/security-group/5a1b6c1e-0000-4000-8000-000000000002/rules/5a1b6c1e-0000-4000-8000-000000000003", args["path"].Value)
	assert.Equal(t, "2001:db8::10", args["sourceIp"].Value)
	assert.Equal(t, "ch-gva-2", args["zone"].Value)
	assert.Equal(t, int64(42), args["elapsedMilliseconds"].Value)
	assert.Equal(t, "admin@example.com", args["userEmail"].Value)
	assert.Equal(t, "example-key", args["apiKeyName"].Value)
	assert.Equal(t, "example-role", args["roleName"].Value)

	// The free-form request maps stay out of the resource.
	for name, v := range args {
		assert.NotContains(t, name, "Params")
		assert.NotEqual(t, e.BodyParams, v.Value, name)
	}
}

// Synthetic: a record with nothing but a handler, as the API documents that
// no field is mandatory; no organization was read.
func TestEventArgsAbsentFields(t *testing.T) {
	var e v3.Event
	require.NoError(t, json.Unmarshal([]byte(`{"handler": "example-handler"}`), &e))

	args := eventArgs(e)
	assert.Nil(t, args["createdAt"].Value, "an absent timestamp is null, not year 1")
	assert.Nil(t, args["statusCode"].Value)
	assert.Nil(t, args["elapsedMilliseconds"].Value)
	assert.Equal(t, "", args["path"].Value)
	assert.Equal(t, "", args["userEmail"].Value)
	assert.Equal(t, "", args["apiKeyName"].Value)
	assert.Equal(t, "", args["roleName"].Value)
}

// Synthetic: request URIs with and without a query string; no organization
// was read.
func TestURIPath(t *testing.T) {
	assert.Equal(t, "/v2/api-key", uriPath("/v2/api-key"))
	assert.Equal(t, "/v2/api-key", uriPath("/v2/api-key?example=value&other=1"))
	assert.Equal(t, "/v2/api-key", uriPath("/v2/api-key#fragment"))
	assert.Equal(t, "", uriPath("?example=value"))
	assert.Equal(t, "", uriPath(""))
}

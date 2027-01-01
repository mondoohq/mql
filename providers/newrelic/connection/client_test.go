// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// newTestClient points a client at a handler, so behavior is asserted against
// responses the HTTP stack actually produced rather than hand-built structs.
func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client := NewClient(srv.Client(), srv.URL, "NRAK-TEST-KEY")
	client.retry.sleep = func(context.Context, time.Duration) error { return nil }
	return client
}

// recordingSleep replaces the client's wait with one that records each wait
// and returns at once, so retry tests run without sleeping.
func recordingSleep(client *Client) *[]time.Duration {
	var waits []time.Duration
	client.retry.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	return &waits
}

// Synthetic: a 429 followed by a 200; no live account showed this.
func TestQueryRetriesRateLimitHonouringRetryAfter(t *testing.T) {
	var calls atomic.Int64
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"ok":true}}`)
	})
	waits := recordingSleep(client)

	var out struct {
		OK bool `json:"ok"`
	}
	require.NoError(t, client.Query(context.Background(), "query{}", nil, &out))
	assert.True(t, out.OK)
	assert.Equal(t, int64(2), calls.Load())
	assert.Equal(t, []time.Duration{3 * time.Second}, *waits)
}

// Synthetic: a 503 followed by a 200; no live account showed this.
func TestQueryRetriesUnavailable(t *testing.T) {
	var calls atomic.Int64
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"data":{}}`)
	})
	waits := recordingSleep(client)

	require.NoError(t, client.Query(context.Background(), "query{}", nil, nil))
	assert.Equal(t, int64(2), calls.Load())
	assert.Equal(t, []time.Duration{time.Second}, *waits)
}

// Synthetic: a gateway that never recovers; no live account showed this.
func TestQueryGivesUpOnUnavailableAfterTwoRetries(t *testing.T) {
	var calls atomic.Int64
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	waits := recordingSleep(client)

	err := client.Query(context.Background(), "query{}", nil, nil)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.True(t, IsTransient(err), "not kept for the rest of the scan")
	assert.Equal(t, int64(3), calls.Load())
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *waits)
}

// Synthetic: a rate limit that never lifts; no live account showed this.
func TestQueryGivesUpOnRateLimitAfterBudget(t *testing.T) {
	var calls atomic.Int64
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "25")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	waits := recordingSleep(client)

	err := client.Query(context.Background(), "query{}", nil, nil)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	// 25s + 25s fits the 60s budget, a third wait would not.
	assert.Equal(t, int64(3), calls.Load())
	assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, *waits)
}

// Synthetic: a 400 is not transient; no live account showed this.
func TestQueryDoesNotRetryBadRequest(t *testing.T) {
	var calls atomic.Int64
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	waits := recordingSleep(client)

	require.Error(t, client.Query(context.Background(), "query{}", nil, nil))
	assert.Equal(t, int64(1), calls.Load())
	assert.Empty(t, *waits)
}

// Synthetic: both Retry-After forms and junk; no live account showed this.
func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	h := func(v string) http.Header { return http.Header{"Retry-After": []string{v}} }

	assert.Equal(t, 7*time.Second, parseRetryAfter(h("7"), now))
	assert.Equal(t, 30*time.Second, parseRetryAfter(h(now.Add(30*time.Second).Format(http.TimeFormat)), now))
	assert.Equal(t, time.Duration(0), parseRetryAfter(h("soon"), now))
	assert.Equal(t, time.Duration(0), parseRetryAfter(h("-1"), now))
	assert.Equal(t, time.Duration(0), parseRetryAfter(nil, now))
}

// Synthetic: an oversized body; no live account showed this.
func TestQueryRejectsOversizedBody(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":"`))
		chunk := make([]byte, 1<<20)
		for i := range chunk {
			chunk[i] = 'a'
		}
		for i := 0; i <= maxResponseBytes>>20; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	err := client.Query(context.Background(), "query{}", nil, nil)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: a well-formed GraphQL response; no live account showed this.
func TestQueryDecodesData(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"actor":{"organization":{"id":"org-1","name":"Example"}}}}`)
	})

	var resp struct {
		Actor struct {
			Organization apiOrganizationForTest `json:"organization"`
		} `json:"actor"`
	}
	require.NoError(t, client.Query(context.Background(), "query{}", nil, &resp))
	assert.Equal(t, "org-1", resp.Actor.Organization.ID)
	assert.Equal(t, "Example", resp.Actor.Organization.Name)
}

type apiOrganizationForTest struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Synthetic: the request a query sends; no live account showed this.
func TestQuerySendsKeyAndVariables(t *testing.T) {
	var seenKey, seenContentType string
	var body map[string]any

	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		seenKey = r.Header.Get("API-Key")
		seenContentType = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_, _ = io.WriteString(w, `{"data":{"ok":true}}`)
	})

	require.NoError(t, client.Query(context.Background(), "query($accountId: Int!){}", map[string]any{"accountId": 42}, nil))

	assert.Equal(t, "NRAK-TEST-KEY", seenKey, "the key travels in the API-Key header, not the URL")
	assert.Equal(t, "application/json", seenContentType)
	assert.Equal(t, "query($accountId: Int!){}", body["query"])
	assert.Equal(t, map[string]any{"accountId": float64(42)}, body["variables"])
}

// A NerdGraph response routinely carries data and errors together. Taking the
// data half would report a truncated collection as a complete one, so the call
// has to fail.
//
// Synthetic: a response carrying both data and errors; no live account showed
// this.
func TestQueryPartialDataWithErrorsFails(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{
			"data": {"actor": {"organization": {"id": "org-1"}}},
			"errors": [{"message":"nope","extensions":{"errorClass":"FORBIDDEN"}}]
		}`)
	})

	var resp map[string]any
	err := client.Query(context.Background(), "query{}", nil, &resp)
	require.Error(t, err)
	assert.True(t, IsForbidden(err))
	assert.Empty(t, resp, "no partial data may reach the caller")
}

// Synthetic: a non-200 HTTP response; no live account showed this.
func TestQueryHTTPStatusIsPreserved(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"not authorized"}`)
	})

	err := client.Query(context.Background(), "query{}", nil, nil)
	require.Error(t, err)

	var statusErr *HTTPStatusError
	require.True(t, errors.As(err, &statusErr))
	assert.Equal(t, http.StatusForbidden, statusErr.StatusCode)
}

// Synthetic: a response with null data; no live account showed this.
func TestQueryEmptyDataIsAnError(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})

	err := client.Query(context.Background(), "query{}", nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no data and no error")
}

// Synthetic: a body that is not JSON; no live account showed this.
func TestQueryMalformedBodyIsAnError(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `not json`)
	})

	err := client.Query(context.Background(), "query{}", nil, nil)
	require.Error(t, err)
	assert.False(t, IsForbidden(err), "a decode failure says nothing about permissions")
	assert.False(t, IsNotFound(err), "a decode failure is not an absence")
}

// transportFailure produces the error a dropped connection yields, by pointing
// a client at a server that has already been shut down.
func transportFailure(t *testing.T) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	client := NewClient(srv.Client(), srv.URL, "NRAK-TEST-KEY")
	srv.Close()

	err := client.Query(context.Background(), "query{}", nil, nil)
	require.Error(t, err)
	return err
}

func graphQLErr(classes ...string) error {
	entries := make([]GraphQLError, 0, len(classes))
	for _, class := range classes {
		entries = append(entries, GraphQLError{
			Message:    "something happened",
			Extensions: GraphQLErrorExtensions{ErrorClass: class},
		})
	}
	return &QueryError{Errors: entries}
}

// Synthetic: forbidden, other and transport errors; no live account showed
// this.
func TestIsForbidden(t *testing.T) {
	t.Run("nil is not a definitive answer", func(t *testing.T) {
		assert.False(t, IsForbidden(nil))
	})

	// This is the case the classifier exists to get right. A network blip that
	// was read as "not permitted" would degrade the field to null and let an
	// audit pass on data nobody ever read.
	t.Run("transport failure is not a definitive answer", func(t *testing.T) {
		assert.False(t, IsForbidden(transportFailure(t)))
		assert.False(t, IsForbidden(errors.New("dial tcp: connection refused")))
		assert.False(t, IsForbidden(errors.New("403 Forbidden")), "the message text is not evidence")
	})

	t.Run("http statuses", func(t *testing.T) {
		assert.True(t, IsForbidden(&HTTPStatusError{StatusCode: http.StatusUnauthorized}))
		assert.True(t, IsForbidden(&HTTPStatusError{StatusCode: http.StatusForbidden}))
		assert.False(t, IsForbidden(&HTTPStatusError{StatusCode: http.StatusNotFound}))
		assert.False(t, IsForbidden(&HTTPStatusError{StatusCode: http.StatusInternalServerError}))
		assert.False(t, IsForbidden(&HTTPStatusError{StatusCode: http.StatusTooManyRequests}))
	})

	t.Run("graphql error classes", func(t *testing.T) {
		assert.True(t, IsForbidden(graphQLErr("UNAUTHORIZED")))
		assert.True(t, IsForbidden(graphQLErr("FORBIDDEN")))
		assert.True(t, IsForbidden(graphQLErr("VALIDATION_ERROR", "FORBIDDEN")))
		assert.False(t, IsForbidden(graphQLErr("NOT_FOUND")))
		assert.False(t, IsForbidden(graphQLErr("INTERNAL_SERVER_ERROR")))
		assert.False(t, IsForbidden(graphQLErr("")))
	})

	t.Run("wrapped errors still classify", func(t *testing.T) {
		assert.True(t, IsForbidden(fmt.Errorf("listing keys: %w", graphQLErr("FORBIDDEN"))))
		assert.True(t, IsForbidden(fmt.Errorf("listing keys: %w", &HTTPStatusError{StatusCode: 401})))
	})
}

// Synthetic: not-found, other and transport errors; no live account showed
// this.
func TestIsNotFound(t *testing.T) {
	assert.False(t, IsNotFound(nil))
	assert.False(t, IsNotFound(transportFailure(t)), "a dropped connection is not an absence")
	assert.False(t, IsNotFound(errors.New("404 not found")), "the message text is not evidence")

	assert.True(t, IsNotFound(&HTTPStatusError{StatusCode: http.StatusNotFound}))
	assert.False(t, IsNotFound(&HTTPStatusError{StatusCode: http.StatusForbidden}))

	assert.True(t, IsNotFound(graphQLErr("NOT_FOUND")))
	assert.False(t, IsNotFound(graphQLErr("FORBIDDEN")))
	assert.True(t, IsNotFound(fmt.Errorf("wrapped: %w", graphQLErr("NOT_FOUND"))))
}

// Synthetic: GraphQL errors with and without classes; no live account showed
// this.
func TestQueryErrorMessage(t *testing.T) {
	err := &QueryError{Errors: []GraphQLError{
		{Message: "no access", Extensions: GraphQLErrorExtensions{ErrorClass: "FORBIDDEN"}},
		{Message: "bad field"},
	}}
	assert.Equal(t, "the New Relic API reported: FORBIDDEN: no access; bad field", err.Error())
	assert.Equal(t, []string{"FORBIDDEN", ""}, err.Classes())

	empty := &QueryError{}
	assert.Contains(t, empty.Error(), "unspecified error")
}

// Synthetic: region spellings; no live account showed this.
func TestNormalizeRegion(t *testing.T) {
	tests := []struct {
		in       string
		region   string
		endpoint string
		wantErr  bool
	}{
		{"", RegionUS, endpointUS, false},
		{"us", RegionUS, endpointUS, false},
		{"US", RegionUS, endpointUS, false},
		{"  us  ", RegionUS, endpointUS, false},
		{"eu", RegionEU, endpointEU, false},
		{"EU", RegionEU, endpointEU, false},
		// An unknown region must not fall back to the US host. An EU account
		// read against the US host answers with an empty organization, which
		// reads as an account with no users and no keys.
		{"apac", "", "", true},
		{"us-east-1", "", "", true},
		{"eu-central", "", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			region, endpoint, err := NormalizeRegion(tc.in)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.region, region)
			assert.Equal(t, tc.endpoint, endpoint)
		})
	}
}

// Synthetic: US and EU account identifiers; no live account showed this.
func TestNewAccountIdentifier(t *testing.T) {
	assert.Equal(t,
		"//platformid.api.mondoo.app/runtime/newrelic/region/us/account/1234567",
		NewAccountIdentifier("us", 1234567))

	// The same account number in the two regions is two different accounts, so
	// the identifiers must differ or one asset would overwrite the other.
	assert.NotEqual(t, NewAccountIdentifier("us", 1234567), NewAccountIdentifier("eu", 1234567))
}

// Synthetic: the platform built for an account; no live account showed this.
func TestNewAccountPlatform(t *testing.T) {
	pf := NewAccountPlatform("eu", 42)
	require.NotNil(t, pf)
	assert.Equal(t, "newrelic", pf.Name)
	assert.Equal(t, []string{"saas", "newrelic", "region", "eu", "account", "42"}, pf.TechnologyUrlSegments)
}

// Synthetic: the status codes and errorClass values come from
// https://docs.newrelic.com/docs/apis/nerdgraph/get-started/nerdgraph-errors/;
// no live target showed them.
func TestQueryClassifiesRefusals(t *testing.T) {
	cases := []struct {
		name   string
		status int
		header map[string]string
		body   string
		kind   llx.ErrorKind
	}{
		{name: "rejected key", status: http.StatusUnauthorized, body: `{}`, kind: llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{name: "forbidden status", status: http.StatusForbidden, body: `{}`, kind: llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{name: "rate limited", status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "7"}, body: `{}`, kind: llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{name: "server error", status: http.StatusServiceUnavailable, body: `{}`, kind: llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{name: "graphql forbidden", status: http.StatusOK, body: `{"errors":[{"message":"no","extensions":{"errorClass":"FORBIDDEN"}}]}`, kind: llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{name: "graphql unauthorized field", status: http.StatusOK, body: `{"errors":[{"message":"no","extensions":{"errorClass":"UNAUTHORIZED"}}]}`, kind: llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{name: "graphql not found", status: http.StatusOK, body: `{"errors":[{"message":"no","extensions":{"errorClass":"NOT_FOUND"}}]}`, kind: llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{name: "unparseable body", status: http.StatusOK, body: `<html>`, kind: llx.ErrorKind_ERROR_KIND_MALFORMED_DATA},
		{name: "unclassified graphql error", status: http.StatusOK, body: `{"errors":[{"message":"boom","extensions":{"errorClass":"INTERNAL_SERVER_ERROR"}}]}`, kind: llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{name: "bad request", status: http.StatusBadRequest, body: `{}`, kind: llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			err := client.Query(context.Background(), "query{}", nil, nil)
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
		})
	}
}

// Synthetic: a 429 response with Retry-After; no live account showed this.
func TestQueryRateLimitCarriesRetryAfter(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	err := client.Query(context.Background(), "query{}", nil, nil)
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, 7*time.Second, lerr.RetryAfter)
}

// A dropped connection says nothing about what the key may read, so it stays
// unclassified.
//
// Synthetic: a closed server; no live account showed this.
func TestQueryTransportFailureIsUnclassified(t *testing.T) {
	err := transportFailure(t)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
}

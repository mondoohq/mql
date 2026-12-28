// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testClient(t *testing.T, h http.HandlerFunc) (*Client, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := NewClient("test-token", srv.URL)
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	return c, &waits
}

type item struct {
	ID string `json:"id"`
}

// Synthetic: offset pagination as described at
// https://developer.pagerduty.com/docs/pagination; no account showed this.
func TestListAllWalksOffsets(t *testing.T) {
	var offsets []string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		offsets = append(offsets, r.URL.Query().Get("offset"))
		assert.Equal(t, "100", r.URL.Query().Get("limit"))
		assert.Equal(t, "integrations", r.URL.Query().Get("include[]"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("offset") {
		case "0":
			fmt.Fprint(w, `{"things":[{"id":"A"},{"id":"B"}],"more":true}`)
		case "2":
			fmt.Fprint(w, `{"things":[{"id":"C"}],"more":false}`)
		default:
			t.Errorf("unexpected offset %q", r.URL.Query().Get("offset"))
		}
	})
	items, err := ListAll[item](context.Background(), c, "/things", "things", map[string][]string{"include[]": {"integrations"}})
	require.NoError(t, err)
	assert.Equal(t, []item{{"A"}, {"B"}, {"C"}}, items)
	assert.Equal(t, []string{"0", "2"}, offsets)
}

// Synthetic: a page that says more=true but returns nothing; no account showed
// this.
func TestListAllStopsOnStuckCursor(t *testing.T) {
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			fmt.Fprint(w, `{"things":[{"id":"A"}],"more":true}`)
			return
		}
		fmt.Fprint(w, `{"things":[],"more":true}`)
	})
	items, err := ListAll[item](context.Background(), c, "/things", "things", nil)
	require.NoError(t, err)
	assert.Len(t, items, 1)
	assert.Equal(t, int32(2), calls.Load())
}

// Synthetic: a collection longer than classic pagination can read; the API
// answers 400 past offset 10000 (https://developer.pagerduty.com/docs/pagination).
// No account showed this.
func TestListAllStopsAtTheOffsetCap(t *testing.T) {
	var requests atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if offset+limit > 10000 {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"message":"Invalid Input Provided","code":2001}}`)
			return
		}
		// Pages of 70 make the last page short, so the limit must shrink to fit.
		n := min(70, limit)
		fmt.Fprint(w, `{"things":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				fmt.Fprint(w, ",")
			}
			fmt.Fprintf(w, `{"id":"%d"}`, offset+i)
		}
		fmt.Fprint(w, `],"more":true}`)
	})
	items, err := ListAll[item](context.Background(), c, "/things", "things", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrTruncated)
	assert.Nil(t, items)
	// 142 pages of 70 and one of 60 reach offset 10000 without a 400.
	assert.Equal(t, int32(143), requests.Load())
}

// Synthetic: a null collection decodes as empty; no account showed this.
func TestListAllNullCollection(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"things":null,"more":false}`)
	})
	items, err := ListAll[item](context.Background(), c, "/things", "things", nil)
	require.NoError(t, err)
	assert.Empty(t, items)
}

// Synthetic: headers documented at
// https://developer.pagerduty.com/docs/authentication and
// https://developer.pagerduty.com/docs/versioning.
func TestGetSendsAuthAndVersionHeaders(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Token token=test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "application/vnd.pagerduty+json;version=2", r.Header.Get("Accept"))
		fmt.Fprint(w, `{}`)
	})
	var out map[string]any
	require.NoError(t, c.Get(context.Background(), "/abilities", nil, &out))
}

// Synthetic: 429 with ratelimit-reset as documented at
// https://developer.pagerduty.com/docs/rest-api-rate-limits.
func TestGetRetriesRateLimit(t *testing.T) {
	var calls atomic.Int32
	c, waits := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("ratelimit-reset", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"abilities":["teams"]}`)
	})
	var out struct {
		Abilities []string `json:"abilities"`
	}
	require.NoError(t, c.Get(context.Background(), "/abilities", nil, &out))
	assert.Equal(t, []string{"teams"}, out.Abilities)
	assert.Equal(t, []time.Duration{7 * time.Second}, *waits)
}

// Synthetic: a rate limit that never lifts; no account showed this.
func TestGetGivesUpOnPersistentRateLimit(t *testing.T) {
	c, waits := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	var out map[string]any
	err := c.Get(context.Background(), "/users", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	assert.Len(t, *waits, maxRetries)
}

// Synthetic: a rate limit whose Retry-After would push the total wait past
// maxRetryWait; no account showed this.
func TestGetRateLimitWaitIsCapped(t *testing.T) {
	var calls atomic.Int32
	c, waits := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "40")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	var out map[string]any
	err := c.Get(context.Background(), "/users", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	// 40s fits the 60s budget, a second 40s does not
	assert.Equal(t, []time.Duration{40 * time.Second}, *waits)
	assert.Equal(t, int32(2), calls.Load())
}

// Synthetic: a gateway failure that clears on retry; no account showed this.
func TestGetRetriesTransientErrors(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			c, waits := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) <= 2 {
					w.WriteHeader(status)
					return
				}
				fmt.Fprint(w, `{"abilities":["teams"]}`)
			})
			var out struct {
				Abilities []string `json:"abilities"`
			}
			require.NoError(t, c.Get(context.Background(), "/abilities", nil, &out))
			assert.Equal(t, []string{"teams"}, out.Abilities)
			assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *waits)
		})
	}
}

// Synthetic: a service that stays unavailable, and a 500 that is not retried;
// no account showed this.
func TestGetGivesUpOnTransientErrors(t *testing.T) {
	var calls atomic.Int32
	c, waits := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	var out map[string]any
	err := c.Get(context.Background(), "/users", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	assert.Len(t, *waits, maxTransientRetries)
	assert.Equal(t, int32(maxTransientRetries+1), calls.Load())

	calls.Store(0)
	c, waits = testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	require.Error(t, c.Get(context.Background(), "/users", nil, &out))
	assert.Empty(t, *waits)
	assert.Equal(t, int32(1), calls.Load())
}

// Synthetic: error statuses from
// https://developer.pagerduty.com/docs/errors; no account showed these.
func TestGetClassifiesErrors(t *testing.T) {
	cases := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusPaymentRequired, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusServiceUnavailable, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		// a 404 is not classified: the caller decides whether it is an absence
		{http.StatusNotFound, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range cases {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, `{"error":{"message":"Access Denied","code":2010}}`)
			})
			var out map[string]any
			err := c.Get(context.Background(), "/webhook_subscriptions", nil, &out)
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
			var apiErr *APIError
			require.True(t, errors.As(err, &apiErr))
			assert.Equal(t, tc.status, apiErr.StatusCode)
			assert.Equal(t, 2010, apiErr.Code)
			assert.Equal(t, "Access Denied", apiErr.Message)
			assert.Equal(t, tc.status == http.StatusNotFound, IsNotFound(err))
		})
	}
}

// Synthetic: a transport failure must not be mistaken for a refusal.
func TestClassifyLeavesTransportErrors(t *testing.T) {
	err := Classify(errors.New("connection refused"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
}

// Synthetic: a response body that is not JSON; no account showed this.
func TestGetMalformedBody(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html>`)
	})
	var out map[string]any
	err := c.Get(context.Background(), "/users", nil, &out)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func TestRetryAfter(t *testing.T) {
	h := http.Header{}
	assert.Equal(t, time.Duration(0), retryAfter(h))
	h.Set("Ratelimit-Reset", "12")
	assert.Equal(t, 12*time.Second, retryAfter(h))
	h.Set("Retry-After", "5")
	assert.Equal(t, 5*time.Second, retryAfter(h))
	h = http.Header{}
	h.Set("Retry-After", "Wed, 21 Oct 2015 07:28:00 GMT")
	assert.Equal(t, time.Duration(0), retryAfter(h))
}

// Synthetic: html_url values follow the documented examples
// (https://subdomain.pagerduty.com/users/PXPGF42).
func TestAccountSubdomain(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/users", r.URL.Path)
		assert.Equal(t, "1", r.URL.Query().Get("limit"))
		fmt.Fprint(w, `{"users":[{"id":"PXPGF42","html_url":"https://acme.pagerduty.com/users/PXPGF42"}],"more":true}`)
	})
	sub, err := c.AccountSubdomain(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "acme", sub)
}

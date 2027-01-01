// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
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

func testConn(srv *httptest.Server) *DopplerConnection {
	return &DopplerConnection{
		token: "test-token", baseURL: srv.URL, client: srv.Client(),
		sleepFn: func(context.Context, time.Duration) error { return nil },
	}
}

// recordingConn is testConn that records each retry wait instead of sleeping.
func recordingConn(srv *httptest.Server, waits *[]time.Duration) *DopplerConnection {
	c := testConn(srv)
	c.sleepFn = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
	return c
}

type item struct {
	ID string `json:"id"`
}

func TestGetPagesStopsAtEmptyPage(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "backend", r.URL.Query().Get("project"))
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		switch r.URL.Query().Get("page") {
		case "1":
			_, _ = io.WriteString(w, `{"page":1,"items":[{"id":"a"},{"id":"b"}]}`)
		case "2":
			_, _ = io.WriteString(w, `{"page":2,"items":[{"id":"c"}]}`)
		default:
			_, _ = io.WriteString(w, `{"page":3,"items":[]}`)
		}
	}))
	defer srv.Close()

	got, err := GetPages[item](context.Background(), testConn(srv), "/v3/things", map[string][]string{"project": {"backend"}}, "items", 0)
	require.NoError(t, err)
	assert.Equal(t, []item{{"a"}, {"b"}, {"c"}}, got)
	assert.Equal(t, int32(3), calls)
}

// Synthetic: a caller that sets its own page size keeps it.
func TestGetPagesKeepsCallerPageSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "5", r.URL.Query().Get("per_page"))
		_, _ = io.WriteString(w, `{"items":[]}`)
	}))
	defer srv.Close()

	_, err := GetPages[item](context.Background(), testConn(srv), "/v3/things", map[string][]string{"per_page": {"5"}}, "items", 0)
	require.NoError(t, err)
}

// Synthetic: an endpoint that ignores per_page answers 20 elements a page; a
// short first page must not end the walk.
func TestGetPagesContinuesAfterShortPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "1":
			_, _ = io.WriteString(w, `{"items":[{"id":"a"}]}`)
		case "2":
			_, _ = io.WriteString(w, `{"items":[{"id":"b"}]}`)
		default:
			_, _ = io.WriteString(w, `{"items":[]}`)
		}
	}))
	defer srv.Close()

	got, err := GetPages[item](context.Background(), testConn(srv), "/v3/things", nil, "items", 0)
	require.NoError(t, err)
	assert.Equal(t, []item{{"a"}, {"b"}}, got)
}

func TestGetPagesStopsWhenPageIsIgnored(t *testing.T) {
	// Synthetic: an endpoint that ignores the page parameter answers every
	// request with the same page; it must not loop or duplicate records.
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_, _ = io.WriteString(w, `{"items":[{"id":"a"}]}`)
	}))
	defer srv.Close()

	got, err := GetPages[item](context.Background(), testConn(srv), "/v3/things", nil, "items", 0)
	require.NoError(t, err)
	assert.Equal(t, []item{{"a"}}, got)
	assert.Equal(t, int32(2), calls)
}

func TestGetPagesHonoursLimit(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		_, _ = fmt.Fprintf(w, `{"logs":[{"id":"%d"}]}`, n)
	}))
	defer srv.Close()

	got, err := GetPages[item](context.Background(), testConn(srv), "/v3/logs", nil, "logs", 2)
	require.NoError(t, err)
	assert.Equal(t, []item{{"1"}, {"2"}}, got)
	assert.Equal(t, int32(2), calls)
}

func TestGetPagesMissingKeyIsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"page":1,"items":null}`)
	}))
	defer srv.Close()

	got, err := GetPages[item](context.Background(), testConn(srv), "/v3/things", nil, "items", 0)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Synthetic: a rate-limited request is retried after the Retry-After wait.
func TestGetRetriesRateLimit(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"id":"ok"}`)
	}))
	defer srv.Close()

	var waits []time.Duration
	var out item
	require.NoError(t, recordingConn(srv, &waits).Get(context.Background(), "/v3/workplace", nil, &out))
	assert.Equal(t, "ok", out.ID)
	assert.Equal(t, int32(2), calls)
	assert.Equal(t, []time.Duration{7 * time.Second}, waits)
}

// Synthetic: a 429 without Retry-After backs off exponentially and gives up
// after maxRateLimitRetries retries.
func TestGetRateLimitBackoffGivesUp(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	var waits []time.Duration
	err := recordingConn(srv, &waits).Get(context.Background(), "/v3/workplace", nil, nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrTooManyRequests), "got %v", err)
	assert.Equal(t, int32(maxRateLimitRetries+1), calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, waits)
}

// Synthetic: retries stop once the waits would exceed maxRetryWait.
func TestGetRetryWaitIsCapped(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Retry-After", "40")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	var waits []time.Duration
	err := recordingConn(srv, &waits).Get(context.Background(), "/v3/workplace", nil, nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrTooManyRequests), "got %v", err)
	assert.Equal(t, int32(2), calls)
	assert.Equal(t, []time.Duration{40 * time.Second}, waits)
}

// Synthetic: a gateway error is retried and the next answer used.
func TestGetRetriesGatewayError(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if atomic.AddInt32(&calls, 1) == 1 {
					w.WriteHeader(status)
					return
				}
				_, _ = io.WriteString(w, `{"id":"ok"}`)
			}))
			defer srv.Close()

			var waits []time.Duration
			var out item
			require.NoError(t, recordingConn(srv, &waits).Get(context.Background(), "/v3/workplace", nil, &out))
			assert.Equal(t, "ok", out.ID)
			assert.Equal(t, int32(2), calls)
			assert.Equal(t, []time.Duration{time.Second}, waits)
		})
	}
}

// Synthetic: a persistent gateway error gives up after maxServerRetries
// retries; a 500 is not retried.
func TestGetGatewayErrorGivesUp(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	var waits []time.Duration
	err := recordingConn(srv, &waits).Get(context.Background(), "/v3/workplace", nil, nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrTargetUnavailable), "got %v", err)
	assert.Equal(t, int32(maxServerRetries+1), calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, waits)

	calls = 0
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv500.Close()
	require.Error(t, testConn(srv500).Get(context.Background(), "/v3/workplace", nil, nil))
	assert.Equal(t, int32(1), calls)
}

func TestGetClassifiesErrors(t *testing.T) {
	tests := []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, llx.ErrUnauthenticated},
		{http.StatusForbidden, llx.ErrForbidden},
		{http.StatusServiceUnavailable, llx.ErrTargetUnavailable},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, `{"messages":["Invalid Auth token"],"success":false}`)
			}))
			defer srv.Close()

			err := testConn(srv).Get(context.Background(), "/v3/workplace", nil, nil)
			require.Error(t, err)
			assert.True(t, errors.Is(err, tt.want), "got %v", err)
			assert.Contains(t, err.Error(), "Invalid Auth token")
		})
	}
}

// Synthetic: a deleted project or config answers 404; no target showed this.
func TestGetClassifiesNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"messages":["Could not find requested project"],"success":false}`)
	}))
	defer srv.Close()

	err := testConn(srv).Get(context.Background(), "/v3/environments", nil, nil)
	require.Error(t, err)
	assert.True(t, IsNotFound(err))
	assert.True(t, errors.Is(err, llx.ErrNotFound), "got %v", err)
	assert.False(t, errors.Is(err, llx.ErrForbidden))
	assert.Contains(t, err.Error(), "Could not find requested project")
}

func TestTransportErrorIsNotForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	conn := testConn(srv)
	srv.Close()

	err := conn.Get(context.Background(), "/v3/workplace", nil, nil)
	require.Error(t, err)
	assert.False(t, errors.Is(err, llx.ErrForbidden))
	assert.True(t, errors.Is(err, llx.ErrTargetUnavailable))
}

func TestClassifyRateLimitKeepsRetryAfter(t *testing.T) {
	err := Classify(&APIError{StatusCode: http.StatusTooManyRequests, Path: "/v3/logs", RetryAfter: 30 * time.Second})
	assert.True(t, errors.Is(err, llx.ErrTooManyRequests))
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, 30*time.Second, lerr.RetryAfter)
}

func TestParseRetryAfter(t *testing.T) {
	assert.Equal(t, 5*time.Second, parseRetryAfter("5"))
	assert.Equal(t, time.Duration(0), parseRetryAfter(""))
	assert.Equal(t, time.Duration(0), parseRetryAfter("-1"))
	assert.Equal(t, time.Duration(0), parseRetryAfter("Wed, 21 Oct 2015 07:28:00 GMT"))
}

func TestMeDecodes(t *testing.T) {
	// Synthetic: from https://docs.doppler.com/reference/auth-me
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v3/me", r.URL.Path)
		_, _ = io.WriteString(w, `{
  "slug": "5ba6e0fd-a80a-4c39-9e85-3d5230d44e62",
  "name": "Doppler-Test",
  "created_at": "2023-06-15T20:17:33.539Z",
  "last_seen_at": "2023-06-16T17:09:16.079Z",
  "type": "cli",
  "token_preview": "dp.ct...b8aked",
  "workplace": {
    "slug": "2faa85f6610102d983522",
    "name": "Doppler University"
  }
}`)
	}))
	defer srv.Close()

	me, err := testConn(srv).Me(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "5ba6e0fd-a80a-4c39-9e85-3d5230d44e62", me.Slug)
	assert.Equal(t, "cli", me.Type)
	assert.Equal(t, "2faa85f6610102d983522", me.Workplace.Slug)
	assert.Equal(t, "Doppler University", me.Workplace.Name)
	require.NotNil(t, me.LastSeenAt.Ptr())
	assert.Equal(t, time.Date(2023, 6, 16, 17, 9, 16, 79000000, time.UTC), me.LastSeenAt.Ptr().UTC())
}

// Synthetic: a failed /v3/me is not kept; the next call asks again.
func TestMeDoesNotKeepFailure(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"slug":"tok","type":"personal"}`)
	}))
	defer srv.Close()

	conn := testConn(srv)
	_, err := conn.Me(context.Background())
	require.Error(t, err)
	me, err := conn.Me(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "tok", me.Slug)
	_, err = conn.Me(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int32(2), calls)
}

// Synthetic: a timestamp that does not parse; no target showed this.
func TestGetUnparseableTimestampIsMalformedData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"created_at":"yesterday"}`)
	}))
	defer srv.Close()

	var out struct {
		CreatedAt Time `json:"created_at"`
	}
	err := testConn(srv).Get(context.Background(), "/v3/workplace", nil, &out)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "got %v", err)
}

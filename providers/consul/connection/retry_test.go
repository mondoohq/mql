// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scriptedServer answers with the given statuses in order, then 200, and
// counts the requests.
func scriptedServer(t *testing.T, statuses []int, header http.Header) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(atomic.AddInt32(&calls, 1)) - 1
		for k, v := range header {
			w.Header()[k] = v
		}
		if n < len(statuses) {
			w.WriteHeader(statuses[n])
			_, _ = w.Write([]byte("not now"))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// recordingTransport is a retryTransport whose sleeps are recorded, not slept.
func recordingTransport() (*retryTransport, *[]time.Duration) {
	waits := &[]time.Duration{}
	rt := newRetryTransport(http.DefaultTransport)
	rt.sleep = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
	return rt, waits
}

func get(t *testing.T, rt http.RoundTripper, url string, method string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestRetryTransportRateLimitHonoursRetryAfter(t *testing.T) {
	// Synthetic: one 429 asking for a 2 second wait, then success.
	srv, calls := scriptedServer(t, []int{http.StatusTooManyRequests}, http.Header{"Retry-After": {"2"}})
	rt, waits := recordingTransport()

	resp := get(t, rt, srv.URL, http.MethodGet)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), atomic.LoadInt32(calls))
	assert.Equal(t, []time.Duration{2 * time.Second}, *waits)
}

func TestRetryTransportRateLimitGivesUpPastCap(t *testing.T) {
	// Synthetic: a Retry-After longer than the wait cap returns the 429
	// at once instead of stalling the scan.
	srv, calls := scriptedServer(t, []int{http.StatusTooManyRequests}, http.Header{"Retry-After": {"120"}})
	rt, waits := recordingTransport()

	resp := get(t, rt, srv.URL, http.MethodGet)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, int32(1), atomic.LoadInt32(calls))
	assert.Empty(t, *waits)
}

func TestRetryTransportRateLimitAttemptCap(t *testing.T) {
	// Synthetic: an agent answering 429 with a zero wait forever.
	statuses := make([]int, 20)
	for i := range statuses {
		statuses[i] = http.StatusTooManyRequests
	}
	srv, calls := scriptedServer(t, statuses, http.Header{"Retry-After": {"0"}})
	rt, waits := recordingTransport()

	resp := get(t, rt, srv.URL, http.MethodGet)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, int32(maxRateLimitRetries+1), atomic.LoadInt32(calls))
	// no usable Retry-After, so the waits back off exponentially
	assert.Equal(t, []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}, *waits)
}

func TestRetryTransportServerErrorThenSuccess(t *testing.T) {
	// Synthetic: a 503 during a leader election, then success.
	srv, calls := scriptedServer(t, []int{http.StatusServiceUnavailable}, nil)
	rt, waits := recordingTransport()

	resp := get(t, rt, srv.URL, http.MethodGet)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), atomic.LoadInt32(calls))
	assert.Equal(t, []time.Duration{baseBackoff}, *waits)
}

func TestRetryTransportServerErrorGivesUp(t *testing.T) {
	// Synthetic: a gateway failing on every attempt is retried twice.
	srv, calls := scriptedServer(t, []int{502, 504, 503, 503}, nil)
	rt, waits := recordingTransport()

	resp := get(t, rt, srv.URL, http.MethodGet)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(3), atomic.LoadInt32(calls))
	assert.Equal(t, []time.Duration{baseBackoff, 2 * baseBackoff}, *waits)
}

func TestRetryTransportLeavesOtherStatusesAndMethods(t *testing.T) {
	// Synthetic: a 500 is not a passing error, and a write is never resent.
	srv, calls := scriptedServer(t, []int{http.StatusInternalServerError}, nil)
	rt, _ := recordingTransport()
	assert.Equal(t, http.StatusInternalServerError, get(t, rt, srv.URL, http.MethodGet).StatusCode)
	assert.Equal(t, int32(1), atomic.LoadInt32(calls))

	srv, calls = scriptedServer(t, []int{http.StatusServiceUnavailable}, nil)
	assert.Equal(t, http.StatusServiceUnavailable, get(t, rt, srv.URL, http.MethodPut).StatusCode)
	assert.Equal(t, int32(1), atomic.LoadInt32(calls))
}

func TestSleepContextStopsOnCancel(t *testing.T) {
	// Synthetic: a scan cancelled while waiting out a rate limit.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	assert.ErrorIs(t, sleepContext(ctx, time.Hour), context.Canceled)
	assert.Less(t, time.Since(start), time.Second)
}

func TestRetryAfter(t *testing.T) {
	// Synthetic: both header forms RFC 9110 allows, and junk.
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, 5*time.Second, retryAfter(http.Header{"Retry-After": {"5"}}, now))
	assert.Equal(t, 30*time.Second, retryAfter(http.Header{"Retry-After": {now.Add(30 * time.Second).Format(http.TimeFormat)}}, now))
	assert.Zero(t, retryAfter(http.Header{"Retry-After": {now.Add(-time.Minute).Format(http.TimeFormat)}}, now))
	assert.Zero(t, retryAfter(http.Header{"Retry-After": {"soon"}}, now))
	assert.Zero(t, retryAfter(http.Header{"Retry-After": {"-3"}}, now))
	assert.Zero(t, retryAfter(http.Header{}, now))
}

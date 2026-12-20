// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSleeps returns a retryTransport over the server's transport whose sleeps
// are recorded instead of waited.
func fakeSleeps(srv *httptest.Server) (*retryTransport, *[]time.Duration) {
	slept := &[]time.Duration{}
	t := newRetryTransport(srv.Client().Transport)
	t.sleep = func(_ context.Context, d time.Duration) error {
		*slept = append(*slept, d)
		return nil
	}
	return t, slept
}

// statusSequence answers each request with the next status, then 200 with the
// request body echoed.
func statusSequence(t *testing.T, headers http.Header, statuses ...int) (*httptest.Server, *int) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls <= len(statuses) {
			for k, v := range headers {
				w.Header()[k] = v
			}
			w.WriteHeader(statuses[calls-1])
			return
		}
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func post(t *testing.T, rt http.RoundTripper, url, body string) *http.Response {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader([]byte(body)))
	require.NoError(t, err)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// Synthetic: a 429 with Retry-After, then 200. The wait is the header's, and
// the GraphQL body is sent again in full.
func TestRetryHonoursRetryAfterOn429(t *testing.T) {
	srv, calls := statusSequence(t, http.Header{"Retry-After": {"3"}}, http.StatusTooManyRequests)
	rt, slept := fakeSleeps(srv)
	resp := post(t, rt, srv.URL, `{"query":"q"}`)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, `{"query":"q"}`, string(body))
	assert.Equal(t, 2, *calls)
	assert.Equal(t, []time.Duration{3 * time.Second}, *slept)
}

// Synthetic: a 503 without Retry-After, then 200, backs off once.
func TestRetryRecoversFrom503(t *testing.T) {
	srv, calls := statusSequence(t, nil, http.StatusServiceUnavailable)
	rt, slept := fakeSleeps(srv)
	resp := post(t, rt, srv.URL, "x")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 2, *calls)
	assert.Equal(t, []time.Duration{time.Second}, *slept)
}

// Synthetic: 502, 504 and 503 in a row: two retries, then the third answer is
// returned as it is.
func TestRetryGivesUpAfterTwoServerErrors(t *testing.T) {
	srv, calls := statusSequence(t, nil, http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusServiceUnavailable)
	rt, slept := fakeSleeps(srv)
	resp := post(t, rt, srv.URL, "x")
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, 3, *calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *slept)
}

// Synthetic: a server that keeps answering 429 with Retry-After: 25 is given
// up on once another wait would pass the 60 second budget.
func TestRetryGivesUpOn429AfterBudget(t *testing.T) {
	statuses := make([]int, 10)
	for i := range statuses {
		statuses[i] = http.StatusTooManyRequests
	}
	srv, calls := statusSequence(t, http.Header{"Retry-After": {"25"}}, statuses...)
	rt, slept := fakeSleeps(srv)
	resp := post(t, rt, srv.URL, "x")
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, 3, *calls)
	assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, *slept)
}

// Synthetic: 400 and 404 are not retried.
func TestRetryLeavesClientErrorsAlone(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError} {
		srv, calls := statusSequence(t, nil, status)
		rt, slept := fakeSleeps(srv)
		resp := post(t, rt, srv.URL, "x")
		assert.Equal(t, status, resp.StatusCode)
		assert.Equal(t, 1, *calls)
		assert.Empty(t, *slept)
	}
}

// Synthetic: a cancelled context stops the wait.
func TestRetryStopsOnCancelledContext(t *testing.T) {
	srv, _ := statusSequence(t, http.Header{"Retry-After": {"30"}}, http.StatusTooManyRequests)
	rt := newRetryTransport(srv.Client().Transport)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	_, err = rt.RoundTrip(req)
	assert.ErrorIs(t, err, context.Canceled)
}

// Synthetic: Retry-After in seconds, as an HTTP date, absent and malformed.
func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, 7*time.Second, retryAfter(http.Header{"Retry-After": {"7"}}, now))
	assert.Equal(t, 90*time.Second, retryAfter(http.Header{"Retry-After": {"Thu, 01 Jan 2026 12:01:30 GMT"}}, now))
	assert.Equal(t, time.Duration(0), retryAfter(http.Header{"Retry-After": {"Thu, 01 Jan 2026 11:00:00 GMT"}}, now))
	assert.Equal(t, time.Duration(0), retryAfter(http.Header{}, now))
	assert.Equal(t, time.Duration(0), retryAfter(http.Header{"Retry-After": {"soon"}}, now))
	assert.Equal(t, time.Duration(0), retryAfter(http.Header{"Retry-After": {"-3"}}, now))
}

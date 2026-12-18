// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sequence answers each request with the next status of the list and 200
// after the list is used up.
func sequence(t *testing.T, statuses []int, header http.Header) (*httptest.Server, *atomic.Int32) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1)) - 1
		if n < len(statuses) {
			for k, v := range header {
				w.Header()[k] = v
			}
			w.WriteHeader(statuses[n])
			_, _ = w.Write([]byte("try again"))
			return
		}
		_, _ = w.Write([]byte(`["global"]`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// testTransport records the waits instead of sleeping.
func testTransport(waits *[]time.Duration) *retryTransport {
	tr := newRetryTransport(http.DefaultTransport)
	tr.sleep = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
	return tr
}

func get(t *testing.T, tr http.RoundTripper, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// Synthetic: a 429 with Retry-After is retried after the wait it names.
func TestRetry429HonorsRetryAfter(t *testing.T) {
	srv, calls := sequence(t, []int{429}, http.Header{"Retry-After": {"3"}})
	var waits []time.Duration
	resp := get(t, testTransport(&waits), srv.URL)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), calls.Load())
	assert.Equal(t, []time.Duration{3 * time.Second}, waits)
}

// Synthetic: a 503 is retried with backoff.
func TestRetry503(t *testing.T) {
	srv, calls := sequence(t, []int{503, 502}, nil)
	var waits []time.Duration
	resp := get(t, testTransport(&waits), srv.URL)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(3), calls.Load())
	assert.Equal(t, []time.Duration{baseBackoff, 2 * baseBackoff}, waits)
}

// Synthetic: server errors give up after two retries and hand back the last
// answer.
func TestRetryServerErrorsGiveUp(t *testing.T) {
	srv, calls := sequence(t, []int{504, 504, 504, 504}, nil)
	var waits []time.Duration
	resp := get(t, testTransport(&waits), srv.URL)
	assert.Equal(t, http.StatusGatewayTimeout, resp.StatusCode)
	assert.Equal(t, int32(3), calls.Load())
}

// Synthetic: 429s stop once the waits would pass the cap.
func TestRetry429GivesUpAtCap(t *testing.T) {
	srv, calls := sequence(t, []int{429, 429, 429, 429, 429}, http.Header{"Retry-After": {"25"}})
	var waits []time.Duration
	resp := get(t, testTransport(&waits), srv.URL)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, waits, "a third wait would pass 60s")
	assert.Equal(t, int32(3), calls.Load())
}

// Synthetic: other statuses and non-GET requests are not retried.
func TestRetryOnlyTransientReads(t *testing.T) {
	srv, calls := sequence(t, []int{500, 503}, nil)
	var waits []time.Duration
	tr := testTransport(&waits)
	resp := get(t, tr, srv.URL)
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Equal(t, int32(1), calls.Load())

	req, err := http.NewRequest(http.MethodPut, srv.URL, strings.NewReader("{}"))
	require.NoError(t, err)
	resp, err = tr.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(2), calls.Load())
	assert.Empty(t, waits)
}

// Synthetic: Retry-After in seconds and as an HTTP date.
func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	assert.Equal(t, 5*time.Second, retryAfter("5", now))
	assert.Equal(t, 30*time.Second, retryAfter("Tue, 01 Dec 2026 10:00:30 GMT", now))
	assert.Zero(t, retryAfter("", now))
	assert.Zero(t, retryAfter("-1", now))
	assert.Zero(t, retryAfter("soon", now))
	assert.Zero(t, retryAfter("Tue, 01 Dec 2026 09:00:00 GMT", now), "a date in the past means no wait")
}

// Synthetic: the connection's client goes through the retrying transport, so
// a 503 on the first call is retried.
func TestConnectionRetries(t *testing.T) {
	srv, calls := sequence(t, []int{503}, nil)
	hc, err := retryingHTTPClient(&api.Config{Address: srv.URL, TLSConfig: &api.TLSConfig{}})
	require.NoError(t, err)
	_, ok := hc.Transport.(*retryTransport)
	require.True(t, ok)
	hc.Transport.(*retryTransport).sleep = func(context.Context, time.Duration) error { return nil }
	resp, err := hc.Get(srv.URL)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), calls.Load())
}

// Synthetic: a unix socket address keeps the SDK's own client.
func TestRetryingHTTPClientUnixSocket(t *testing.T) {
	hc, err := retryingHTTPClient(&api.Config{Address: "unix:///var/run/nomad.sock"})
	require.NoError(t, err)
	assert.Nil(t, hc)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveSequence answers each request with the next status of statuses, then
// 200 with body. It records the request bodies it saw.
func serveSequence(t *testing.T, statuses []int, header http.Header) (*httptest.Server, *atomic.Int32, *[]string) {
	t.Helper()
	var calls atomic.Int32
	bodies := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		n := int(calls.Add(1))
		if n <= len(statuses) {
			for k, v := range header {
				w.Header()[k] = v
			}
			w.WriteHeader(statuses[n-1])
			return
		}
		_, _ = w.Write([]byte(`{"Response":{"RequestId":"r"}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &bodies
}

func post(t *testing.T, rt http.RoundTripper, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"Limit":100}`))
	require.NoError(t, err)
	resp, err := (&http.Client{Transport: rt}).Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestRetryTransportRetries429(t *testing.T) {
	// Synthetic: one 429, then success.
	srv, calls, bodies := serveSequence(t, []int{http.StatusTooManyRequests}, nil)
	resp := post(t, newRetryTransportWith(time.Millisecond, 10*time.Millisecond), srv.URL)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), calls.Load())
	assert.Equal(t, []string{`{"Limit":100}`, `{"Limit":100}`}, *bodies, "the POST body is resent on retry")
}

func TestRetryTransportRetries503(t *testing.T) {
	// Synthetic: one 503 from the gateway, then success.
	srv, calls, _ := serveSequence(t, []int{http.StatusServiceUnavailable}, nil)
	resp := post(t, newRetryTransportWith(time.Millisecond, 10*time.Millisecond), srv.URL)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), calls.Load())
}

func TestRetryTransportHonoursRetryAfter(t *testing.T) {
	// Synthetic: a 429 asking for a one-second wait, above the configured
	// maximum backoff of 10ms; the wait is capped at the maximum.
	srv, calls, _ := serveSequence(t, []int{http.StatusTooManyRequests}, http.Header{"Retry-After": {"1"}})
	start := time.Now()
	resp := post(t, newRetryTransportWith(time.Millisecond, 2*time.Second), srv.URL)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), calls.Load())
	assert.GreaterOrEqual(t, time.Since(start), time.Second, "Retry-After is waited out")
}

func TestRetryTransportGivesUp(t *testing.T) {
	// Synthetic: a gateway that keeps answering 502.
	statuses := []int{502, 502, 502, 502, 502, 502}
	srv, calls, _ := serveSequence(t, statuses, nil)
	resp := post(t, newRetryTransportWith(time.Millisecond, 10*time.Millisecond), srv.URL)
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode, "the last answer reaches the SDK")
	assert.Equal(t, int32(1+retryMax), calls.Load())
}

func TestRetryTransportDoesNotRetryOtherErrors(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusForbidden, http.StatusBadRequest} {
		// Synthetic: answers that are the API's verdict, not a transient failure.
		srv, calls, _ := serveSequence(t, []int{status}, nil)
		resp := post(t, newRetryTransportWith(time.Millisecond, 10*time.Millisecond), srv.URL)
		assert.Equal(t, status, resp.StatusCode)
		assert.Equal(t, int32(1), calls.Load(), "status %d", status)
	}
}

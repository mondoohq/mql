// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// retryConn is a connection whose client retries with a 10ms first backoff.
func retryConn(baseURL string) *TwilioConnection {
	c := testConn(baseURL)
	c.client = newHTTPClient(10 * time.Millisecond)
	return c
}

// failingThenOK answers the first n requests with status and headers, then 200.
func failingThenOK(n int32, status int, header map[string]string) (*httptest.Server, *atomic.Int32) {
	calls := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= n {
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"code":20429,"message":"Too Many Requests"}`))
			return
		}
		_, _ = w.Write([]byte(`{"sid":"AC1"}`))
	}))
	return srv, calls
}

func TestRetryOn429ThenSucceeds(t *testing.T) {
	// Synthetic: one 429 before the answer; no target showed this.
	srv, calls := failingThenOK(1, http.StatusTooManyRequests, nil)
	defer srv.Close()

	var out sidRecord
	require.NoError(t, retryConn(srv.URL).Get(context.Background(), HostAPI, "/x.json", &out))
	assert.Equal(t, "AC1", out.Sid)
	assert.Equal(t, int32(2), calls.Load())
}

func TestRetryOn503ThenSucceeds(t *testing.T) {
	// Synthetic: one 503 before the answer; no target showed this.
	srv, calls := failingThenOK(1, http.StatusServiceUnavailable, nil)
	defer srv.Close()

	var out sidRecord
	require.NoError(t, retryConn(srv.URL).Get(context.Background(), HostAPI, "/x.json", &out))
	assert.Equal(t, int32(2), calls.Load())
}

func TestRetryHonoursRetryAfter(t *testing.T) {
	// Synthetic: a 429 asking for one second; no target showed this.
	srv, calls := failingThenOK(1, http.StatusTooManyRequests, map[string]string{"Retry-After": "1"})
	defer srv.Close()

	start := time.Now()
	var out sidRecord
	require.NoError(t, retryConn(srv.URL).Get(context.Background(), HostAPI, "/x.json", &out))
	assert.GreaterOrEqual(t, time.Since(start), time.Second, "the retry must wait as long as Retry-After asks")
	assert.Equal(t, int32(2), calls.Load())
}

func TestRetryGivesUpOn429AfterTheBudget(t *testing.T) {
	// Synthetic: a server that always answers 429; no target showed this.
	srv, calls := failingThenOK(1000, http.StatusTooManyRequests, nil)
	defer srv.Close()

	var out sidRecord
	err := retryConn(srv.URL).Get(context.Background(), HostAPI, "/x.json", &out)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr, "the last answer passes through, so the 429 is still classified")
	assert.Equal(t, http.StatusTooManyRequests, apiErr.StatusCode)
	assert.Equal(t, int32(maxRetries+1), calls.Load())
}

func TestRetryGivesUpOn5xxAfterTwoRetries(t *testing.T) {
	// Synthetic: a server that always answers 502; no target showed this.
	srv, calls := failingThenOK(1000, http.StatusBadGateway, nil)
	defer srv.Close()

	var out sidRecord
	err := retryConn(srv.URL).Get(context.Background(), HostAPI, "/x.json", &out)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadGateway, apiErr.StatusCode)
	assert.Equal(t, int32(maxServerErrorRetries+1), calls.Load())
}

func TestNoRetryOnOtherErrors(t *testing.T) {
	// Synthetic: a 401 and a 500 are answers, not transient; no target showed this.
	for _, status := range []int{http.StatusUnauthorized, http.StatusNotFound, http.StatusInternalServerError} {
		srv, calls := failingThenOK(1000, status, nil)
		var out sidRecord
		require.Error(t, retryConn(srv.URL).Get(context.Background(), HostAPI, "/x.json", &out))
		assert.Equal(t, int32(1), calls.Load(), "status %d", status)
		srv.Close()
	}
}

func TestNoRetryOnUntrustedCertificate(t *testing.T) {
	// Synthetic: a TLS server whose certificate the client does not trust;
	// no target showed this.
	conns := &atomic.Int32{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"sid":"AC1"}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	var out sidRecord
	err := retryConn(srv.URL).Get(context.Background(), HostAPI, "/x.json", &out)
	require.Error(t, err)
	assert.True(t, permanentTransportError(err), "the certificate error reaches the caller: %v", err)
	assert.Equal(t, int32(1), conns.Load(), "an untrusted certificate is not retried")
}

func TestPermanentTransportError(t *testing.T) {
	// Synthetic: transport errors as net/http wraps them; no target showed these.
	assert.True(t, permanentTransportError(fmt.Errorf("get: %w", &net.DNSError{Err: "no such host", Name: "x.twilio.com", IsNotFound: true})))
	assert.False(t, permanentTransportError(&net.DNSError{Err: "server misbehaving", Name: "x.twilio.com", IsTemporary: true}), "a failed lookup may succeed later")
	assert.True(t, permanentTransportError(fmt.Errorf("get: %w", x509.UnknownAuthorityError{})))
	assert.True(t, permanentTransportError(x509.HostnameError{Host: "x.twilio.com"}))
	assert.False(t, permanentTransportError(&net.OpError{Op: "dial", Err: errors.New("connection refused")}))
	assert.False(t, permanentTransportError(errors.New("unexpected EOF")))
}

func TestBackoffCapsRetryAfter(t *testing.T) {
	// Synthetic: Retry-After values; no target showed these.
	resp := func(status int, ra string) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": []string{ra}}}
	}
	assert.Equal(t, 5*time.Second, backoff(time.Second, 8*time.Second, 1, resp(429, "5")))
	assert.Equal(t, maxRetryWait, backoff(time.Second, 8*time.Second, 1, resp(429, "3600")), "a long Retry-After is capped")
	assert.Equal(t, 2*time.Second, backoff(time.Second, 8*time.Second, 1, resp(502, "")))
	assert.Equal(t, 8*time.Second, backoff(time.Second, 8*time.Second, 10, resp(502, "")), "exponential backoff is capped")
}

func TestRetryAfterParsesSecondsAndDates(t *testing.T) {
	// Synthetic: both Retry-After forms of RFC 9110; no target showed these.
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, 30*time.Second, retryAfter("30", now))
	assert.Equal(t, 90*time.Second, retryAfter("Thu, 01 Jan 2026 00:01:30 GMT", now))
	assert.Zero(t, retryAfter("", now))
	assert.Zero(t, retryAfter("-1", now))
	assert.Zero(t, retryAfter("soon", now))
	assert.Zero(t, retryAfter("Wed, 31 Dec 2025 23:59:00 GMT", now), "a date in the past asks for no wait")
}

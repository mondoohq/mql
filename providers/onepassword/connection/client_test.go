// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func serveStatus(status int, body string, headers map[string]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

// Synthetic: the error envelopes of Connect, the Users API and SCIM, served by a test server.
func TestGetErrorEnvelopes(t *testing.T) {
	cases := []struct {
		name, body, wantCode, wantMsg string
		status                        int
	}{
		// Synthetic: from https://www.1password.dev/connect/api-reference (error object {status, message})
		{"connect", `{"status":403,"message":"vault ytrfte14kw1uex5txaore1emkz is not in scope"}`, "", "vault ytrfte14kw1uex5txaore1emkz is not in scope", 403},
		// Synthetic: from https://www.1password.dev/users-api/reference (error object {code, message})
		{"users api", `{"code":"permission_denied","message":"missing scope users.view"}`, "permission_denied", "missing scope users.view", 403},
		// Synthetic: from RFC 7644 section 3.12 (SCIM error {detail, status})
		{"scim", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"Resource 2819c223 not found","status":"404"}`, "", "Resource 2819c223 not found", 404},
		// Synthetic: https://www.1password.dev/events-api/v3/conventions says an expired token can return 403 with an empty body.
		{"empty body", ``, "", "", 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := serveStatus(tc.status, tc.body, nil)
			defer srv.Close()
			err := NewAPIClient("test", srv.URL, srv.Client()).Get(context.Background(), "/x", nil, &struct{}{})
			var apiErr *APIError
			require.True(t, errors.As(err, &apiErr))
			assert.Equal(t, tc.status, apiErr.StatusCode)
			assert.Equal(t, tc.wantCode, apiErr.Code)
			assert.Equal(t, tc.wantMsg, apiErr.Message)
		})
	}
}

// Synthetic: a response body that is not JSON.
func TestGetMalformedBody(t *testing.T) {
	srv := serveStatus(200, `{"results": [`, nil)
	defer srv.Close()
	err := NewAPIClient("test", srv.URL, srv.Client()).Get(context.Background(), "/x", nil, &struct{}{})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: HTTP status codes of each error kind and a transport error.
func TestClassify(t *testing.T) {
	get := func(status int, headers map[string]string) error {
		srv := serveStatus(status, `{"code":"x","message":"y"}`, headers)
		defer srv.Close()
		c, _ := recordingClient(srv)
		return c.Get(context.Background(), "/x", nil, &struct{}{})
	}

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(Classify(get(401, nil), "")))

	forbidden := Classify(get(403, nil), "users.view")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(forbidden))
	var lerr *llx.Error
	require.True(t, errors.As(forbidden, &lerr))
	assert.Equal(t, []string{"users.view"}, lerr.Permissions)

	limited := Classify(get(429, map[string]string{"Retry-After": "30"}), "")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(limited))
	require.True(t, errors.As(limited, &lerr))
	assert.Equal(t, 30*time.Second, lerr.RetryAfter)

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(Classify(get(503, nil), "")))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(get(500, nil), "")))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(get(404, nil), "")))

	// A transport failure is not a refusal.
	transport := NewAPIClient("test", "http://127.0.0.1:1", http.DefaultClient).Get(context.Background(), "/x", nil, &struct{}{})
	require.Error(t, transport)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(transport, "")))
	assert.Nil(t, Classify(nil, ""))
}

// Synthetic: an OAuth token endpoint that refuses the client credentials.
func TestOAuthRefusalIsUnauthenticated(t *testing.T) {
	// Synthetic: from https://www.1password.dev/static/files/users-api/1password-oauth-api_v1_2026-10-05.yaml (invalid_client)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/oauth/token" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"Client authentication failed."}`))
			return
		}
		t.Errorf("API reached without a token: %s", r.URL.Path)
	}))
	defer srv.Close()

	conn := testConn(t, srv, Options{ClientID: "id", ClientSecret: "bad", AccountID: "WX52YXL2MVEPBK43P3R4XMWKXI", APIURL: srv.URL})
	_, err := conn.ListUsers(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
}

// recordingClient returns a client for srv whose retries record their wait
// instead of sleeping.
func recordingClient(srv *httptest.Server) (*APIClient, *[]time.Duration) {
	var waits []time.Duration
	c := NewAPIClient("test", srv.URL, srv.Client())
	c.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	return c, &waits
}

// sequenceServer answers with the given statuses in turn, then 200 with
// {"ok":true}.
func sequenceServer(statuses []int, headers map[string]string) (*httptest.Server, *int) {
	calls := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls <= len(statuses) {
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(statuses[calls-1])
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})), &calls
}

// Synthetic: rate limits and gateway errors followed by a success; no
// target showed these.
func TestGetRetries(t *testing.T) {
	var out struct {
		OK bool `json:"ok"`
	}
	t.Run("429 honours Retry-After", func(t *testing.T) {
		srv, calls := sequenceServer([]int{429}, map[string]string{"Retry-After": "7"})
		defer srv.Close()
		c, waits := recordingClient(srv)
		require.NoError(t, c.Get(context.Background(), "/x", nil, &out))
		assert.True(t, out.OK)
		assert.Equal(t, 2, *calls)
		assert.Equal(t, []time.Duration{7 * time.Second}, *waits)
	})
	t.Run("429 without Retry-After backs off", func(t *testing.T) {
		srv, calls := sequenceServer([]int{429, 429}, nil)
		defer srv.Close()
		c, waits := recordingClient(srv)
		require.NoError(t, c.Get(context.Background(), "/x", nil, &out))
		assert.Equal(t, 3, *calls)
		assert.Equal(t, []time.Duration{500 * time.Millisecond, time.Second}, *waits)
	})
	t.Run("503 then 200", func(t *testing.T) {
		srv, calls := sequenceServer([]int{503}, nil)
		defer srv.Close()
		c, waits := recordingClient(srv)
		require.NoError(t, c.Get(context.Background(), "/x", nil, &out))
		assert.Equal(t, 2, *calls)
		assert.Equal(t, []time.Duration{500 * time.Millisecond}, *waits)
	})
	t.Run("gateway errors give up after two retries", func(t *testing.T) {
		srv, calls := sequenceServer([]int{502, 504, 503, 503}, nil)
		defer srv.Close()
		c, waits := recordingClient(srv)
		err := c.Get(context.Background(), "/x", nil, &out)
		var apiErr *APIError
		require.True(t, errors.As(err, &apiErr))
		assert.Equal(t, 503, apiErr.StatusCode)
		assert.Equal(t, 3, *calls)
		assert.Len(t, *waits, 2)
	})
	t.Run("rate limit gives up past the wait cap", func(t *testing.T) {
		srv, calls := sequenceServer([]int{429, 429, 429, 429}, map[string]string{"Retry-After": "25"})
		defer srv.Close()
		c, waits := recordingClient(srv)
		err := c.Get(context.Background(), "/x", nil, &out)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(Classify(err, "")))
		assert.Equal(t, 3, *calls, "25s + 25s fit in the 60s cap, a third wait does not")
		assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, *waits)
	})
	t.Run("500 and 404 are not retried", func(t *testing.T) {
		for _, status := range []int{500, 404} {
			srv, calls := sequenceServer([]int{status}, nil)
			c, waits := recordingClient(srv)
			require.Error(t, c.Get(context.Background(), "/x", nil, &out))
			assert.Equal(t, 1, *calls)
			assert.Empty(t, *waits)
			srv.Close()
		}
	})
}

// Synthetic: a 200 response larger than the body cap; no target showed this.
func TestGetBodyCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`"`))
		_, _ = w.Write(make([]byte, maxResponseBody))
	}))
	defer srv.Close()
	err := NewAPIClient("test", srv.URL, srv.Client()).Get(context.Background(), "/x", nil, new(string))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "response larger than")
}

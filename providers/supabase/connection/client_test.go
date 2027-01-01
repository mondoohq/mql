// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// All responses here are synthetic, shaped after the Management API's
// published OpenAPI document; no live project backed these tests.

func testConn(srv *httptest.Server) *SupabaseConnection {
	return &SupabaseConnection{
		token:   "test-token",
		baseURL: srv.URL,
		client:  srv.Client(),
	}
}

func TestGetSendsBearerToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "/v1/projects", r.URL.Path)
		_, _ = io.WriteString(w, `[{"ref":"abcdefghijklmnopqrst"}]`)
	}))
	defer srv.Close()

	var out []struct {
		Ref string `json:"ref"`
	}
	require.NoError(t, testConn(srv).Get(context.Background(), "/v1/projects", nil, &out))
	require.Len(t, out, 1)
	assert.Equal(t, "abcdefghijklmnopqrst", out[0].Ref)
}

func TestReadOnlyQueryPostsToReadOnlyEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		// The read-only variant, never the endpoint that runs as a privileged role.
		assert.Equal(t, "/v1/projects/abcdefghijklmnopqrst/database/query/read-only", r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))

		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, "SELECT 1 AS one", body["query"])
		// The statement timeout stays in force.
		assert.Equal(t, false, body["disable_statement_timeout"])
		_, hasReadOnlyFlag := body["read_only"]
		assert.False(t, hasReadOnlyFlag)

		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `[{"one":1}]`)
	}))
	defer srv.Close()

	var rows []map[string]int
	require.NoError(t, testConn(srv).ReadOnlyQuery(context.Background(), "abcdefghijklmnopqrst", "SELECT 1 AS one", &rows))
	assert.Equal(t, []map[string]int{{"one": 1}}, rows)
}

func TestRateLimitedRequestIsRetried(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"enabled":true}`)
	}))
	defer srv.Close()

	var out struct {
		Enabled bool `json:"enabled"`
	}
	require.NoError(t, testConn(srv).Get(context.Background(), "/v1/projects/x/api-keys/legacy", nil, &out))
	assert.Equal(t, 2, calls)
	assert.True(t, out.Enabled)
}

func TestAPIErrorCarriesMessageAndClassifies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"Your account does not have the necessary privileges"}`)
	}))
	defer srv.Close()

	err := testConn(srv).Get(context.Background(), "/v1/projects/x/network-restrictions", nil, nil)
	require.Error(t, err)
	assert.True(t, IsAuthError(err))
	assert.False(t, IsNotFound(err))
	assert.Contains(t, err.Error(), "necessary privileges")
	assert.NotContains(t, err.Error(), "test-token")

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(Classify(err)))
}

func TestClassify(t *testing.T) {
	cases := []struct {
		status int
		want   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusTooManyRequests, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusServiceUnavailable, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{http.StatusBadRequest, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range cases {
		got := llx.KindOf(Classify(&APIError{StatusCode: tc.status, Path: "/v1/x"}))
		assert.Equal(t, tc.want, got, "status %d", tc.status)
	}

	// A transport error is not an API refusal.
	transport := errors.New("dial tcp: connection refused")
	assert.False(t, IsAuthError(transport))
	assert.Equal(t, transport, Classify(transport))
}

func TestPostSendsNoBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/v1/projects/x/network-bans/retrieve", r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		assert.Empty(t, body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"banned_ipv4_addresses":["192.0.2.10"]}`)
	}))
	defer srv.Close()

	var out struct {
		Banned []string `json:"banned_ipv4_addresses"`
	}
	require.NoError(t, testConn(srv).Post(context.Background(), "/v1/projects/x/network-bans/retrieve", &out))
	assert.Equal(t, []string{"192.0.2.10"}, out.Banned)
}

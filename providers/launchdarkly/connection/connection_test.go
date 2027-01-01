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
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestNormalizeAPIHost(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", DefaultAPIHost},
		{"app.eu.launchdarkly.com", "https://app.eu.launchdarkly.com"},
		{"https://app.launchdarkly.us/", "https://app.launchdarkly.us"},
		{"https://app.launchdarkly.com/api/v2", "https://app.launchdarkly.com"},
		{"http://localhost:8080", "http://localhost:8080"},
	}
	for _, c := range cases {
		got, err := NormalizeAPIHost(c.in)
		require.NoError(t, err, c.in)
		assert.Equal(t, c.want, got, c.in)
	}

	for _, bad := range []string{"ftp://app.launchdarkly.com", "https://user:pass@app.launchdarkly.com", "https://"} {
		_, err := NormalizeAPIHost(bad)
		assert.Error(t, err, bad)
	}
}

func TestAPIVersionFor(t *testing.T) {
	assert.Equal(t, "beta", apiVersionFor("/api/v2/account/ip-allowlist"))
	assert.Equal(t, "20240415", apiVersionFor("/api/v2/members"))
	assert.Equal(t, "20240415", apiVersionFor("/api/v2/account/relay-auto-configs"))
}

func TestClientSendsTokenAndVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v2/caller-identity", r.URL.Path)
		assert.Equal(t, "api-test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "20240415", r.Header.Get("LD-API-Version"))
		// Synthetic: from https://launchdarkly.com/docs/api/other/get-caller-identity
		writeJSON(w, `{"accountId":"acct-1","authKind":"token","tokenKind":"service","tokenName":"scanner","serviceToken":true}`)
	}))
	defer srv.Close()

	conn := testConn(srv)
	identity, err := conn.CallerIdentity(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "acct-1", identity.GetAccountId())
	assert.Equal(t, "service", identity.GetTokenKind())

	// The identity is read once per connection.
	srv.Close()
	again, err := conn.CallerIdentity(context.Background())
	require.NoError(t, err)
	assert.Same(t, identity, again)
}

func TestAccessTokenFromCredentials(t *testing.T) {
	conf := &inventory.Config{Credentials: []*vault.Credential{
		vault.NewPasswordCredential("", "first"),
		vault.NewPasswordCredential("", "second"),
	}}
	assert.Equal(t, "second", accessToken(conf))
	assert.Equal(t, "", accessToken(&inventory.Config{}))
}

func TestNewConnectionRequiresAToken(t *testing.T) {
	t.Setenv(ACCESS_TOKEN_VAR, "")
	_, err := NewLaunchdarklyConnection(1, &inventory.Asset{}, &inventory.Config{})
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)

	t.Setenv(ACCESS_TOKEN_VAR, "from-env")
	t.Setenv(API_HOST_VAR, "app.eu.launchdarkly.com")
	conn, err := NewLaunchdarklyConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
	assert.Equal(t, "https://app.eu.launchdarkly.com", conn.APIHost())
}

func TestCallerIdentityRejectedToken(t *testing.T) {
	// Synthetic: a 401 to the caller identity call; no target showed this.
	srv, _ := failThenServe(100, http.StatusUnauthorized, nil)
	defer srv.Close()

	_, err := testConn(srv).CallerIdentity(context.Background())
	var e *llx.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, e.Kind, "the token is wrong, no role would help")
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope)
}

// fastRetries shortens the retry waits for a test and restores them after.
func fastRetries(t *testing.T) {
	t.Helper()
	oldMin, oldMax, oldCap := retryWaitMin, retryWaitMax, retryWaitCap
	retryWaitMin, retryWaitMax, retryWaitCap = time.Millisecond, 5*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { retryWaitMin, retryWaitMax, retryWaitCap = oldMin, oldMax, oldCap })
}

// failThenServe answers the first fails requests with status and headers,
// then the caller identity.
func failThenServe(fails int32, status int, headers map[string]string) (*httptest.Server, *atomic.Int32) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= fails {
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"code":"error","message":"try again"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accountId":"acct-1","authKind":"token"}`))
	}))
	return srv, &calls
}

func TestRetryTooManyRequestsThenSuccess(t *testing.T) {
	// Synthetic: one 429 with Retry-After 0, then an answer; no target showed this.
	fastRetries(t)
	srv, calls := failThenServe(1, http.StatusTooManyRequests, map[string]string{"Retry-After": "0"})
	defer srv.Close()

	id, err := testConn(srv).CallerIdentity(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "acct-1", id.GetAccountId())
	assert.Equal(t, int32(2), calls.Load())
}

func TestRetryServiceUnavailableThenSuccess(t *testing.T) {
	// Synthetic: two 503 answers without Retry-After, then an answer; no target showed this.
	fastRetries(t)
	srv, calls := failThenServe(2, http.StatusServiceUnavailable, nil)
	defer srv.Close()

	id, err := testConn(srv).CallerIdentity(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "acct-1", id.GetAccountId())
	assert.Equal(t, int32(3), calls.Load())
}

func TestRetryGivesUpAndClassifiesTheLastAnswer(t *testing.T) {
	// Synthetic: a server that keeps answering 502; no target showed this.
	fastRetries(t)
	srv, calls := failThenServe(100, http.StatusBadGateway, nil)
	defer srv.Close()

	_, err := testConn(srv).CallerIdentity(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.Equal(t, int32(retryMax+1), calls.Load())
}

func TestRetryDoesNotRetryARefusal(t *testing.T) {
	// Synthetic: a 403 is final; no target showed this.
	fastRetries(t)
	srv, calls := failThenServe(100, http.StatusForbidden, nil)
	defer srv.Close()

	_, err := testConn(srv).CallerIdentity(context.Background())
	require.Error(t, err)
	assert.Equal(t, int32(1), calls.Load())
}

func TestRetryBackoffHonoursRetryAfter(t *testing.T) {
	fastRetries(t)
	resp := func(status int, h map[string]string) *http.Response {
		r := &http.Response{StatusCode: status, Header: http.Header{}}
		for k, v := range h {
			r.Header.Set(k, v)
		}
		return r
	}
	// Synthetic: Retry-After values and a 10s cap; no target showed this.
	retryWaitCap = 10 * time.Second
	assert.Equal(t, 3*time.Second, retryBackoff(retryWaitMin, retryWaitMax, 0, resp(http.StatusTooManyRequests, map[string]string{"Retry-After": "3"})))
	assert.Equal(t, 3*time.Second, retryBackoff(retryWaitMin, retryWaitMax, 0, resp(http.StatusServiceUnavailable, map[string]string{"Retry-After": "3"})))
	// A wait above the cap is cut to the cap.
	assert.Equal(t, 10*time.Second, retryBackoff(retryWaitMin, retryWaitMax, 0, resp(http.StatusTooManyRequests, map[string]string{"Retry-After": "3600"})))
	// Without a header, the wait backs off between min and max.
	d := retryBackoff(retryWaitMin, retryWaitMax, 1, resp(http.StatusTooManyRequests, nil))
	assert.True(t, d >= retryWaitMin && d <= retryWaitMax, "backoff %v outside [%v, %v]", d, retryWaitMin, retryWaitMax)
	d = retryBackoff(retryWaitMin, retryWaitMax, 1, resp(http.StatusBadGateway, map[string]string{"Retry-After": "3"}))
	assert.True(t, d <= retryWaitMax, "a 502 ignores Retry-After, got %v", d)
}

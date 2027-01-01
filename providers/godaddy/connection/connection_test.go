// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearEnv(t *testing.T) {
	t.Helper()
	t.Setenv(EnvAPIKey, "")
	t.Setenv(EnvAPISecret, "")
	t.Setenv(EnvShopperID, "")
	t.Setenv(EnvOTE, "")
	t.Setenv(EnvToken, "")
}

func TestGetCredentials(t *testing.T) {
	t.Run("config credential wins over the environment", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIKey, "env-key")
		t.Setenv(EnvAPISecret, "env-secret")
		conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-key", "flag-secret")}}
		key, secret := GetCredentials(conf)
		assert.Equal(t, "flag-key", key)
		assert.Equal(t, "flag-secret", secret)
	})

	t.Run("environment fills in when no flag is given", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIKey, "env-key")
		t.Setenv(EnvAPISecret, "env-secret")
		key, secret := GetCredentials(&inventory.Config{})
		assert.Equal(t, "env-key", key)
		assert.Equal(t, "env-secret", secret)
	})

	t.Run("a flag for the key alone keeps the secret from the environment", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPISecret, "env-secret")
		conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-key", "")}}
		key, secret := GetCredentials(conf)
		assert.Equal(t, "flag-key", key)
		assert.Equal(t, "env-secret", secret)
	})
}

func TestNewGodaddyConnection(t *testing.T) {
	t.Run("errors without a secret", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIKey, "only-key")
		_, err := NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{})
		require.Error(t, err)
	})

	t.Run("account id is the shopper id when configured", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIKey, "k")
		t.Setenv(EnvAPISecret, "s")
		conn, err := NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionShopperID: "123456"}})
		require.NoError(t, err)
		assert.Equal(t, "123456", conn.AccountID())
		assert.Equal(t, "123456", conn.ShopperID())
		assert.Equal(t, PlatformIdGodaddyAccount+"123456", conn.PlatformID())
	})

	t.Run("shopper id falls back to the environment", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIKey, "k")
		t.Setenv(EnvAPISecret, "s")
		t.Setenv(EnvShopperID, "777")
		conn, err := NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{})
		require.NoError(t, err)
		assert.Equal(t, "777", conn.ShopperID())
	})

	t.Run("without a shopper id the account id is a stable key fingerprint", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPISecret, "s")
		mk := func(key string) string {
			conn, err := NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{
				Credentials: []*vault.Credential{vault.NewPasswordCredential(key, "")},
			})
			require.NoError(t, err)
			assert.Equal(t, "", conn.ShopperID())
			return conn.AccountID()
		}
		a := mk("key-a")
		assert.Equal(t, a, mk("key-a"))
		assert.NotEqual(t, a, mk("key-b"))
		assert.NotContains(t, a, "key-a", "the fingerprint must not carry the key itself")
		assert.Len(t, a, len("key-")+16)
	})
}

func TestBaseURL(t *testing.T) {
	clearEnv(t)
	assert.Equal(t, ProductionBaseURL, BaseURL(&inventory.Config{}))
	assert.Equal(t, OTEBaseURL, BaseURL(&inventory.Config{Options: map[string]string{OptionOTE: "true"}}))
	assert.Equal(t, ProductionBaseURL, BaseURL(&inventory.Config{Options: map[string]string{OptionOTE: "false"}}))
	assert.Equal(t, "http://x", BaseURL(&inventory.Config{Options: map[string]string{OptionOTE: "true", OptionBaseURL: "http://x"}}))

	t.Setenv(EnvOTE, "1")
	assert.Equal(t, OTEBaseURL, BaseURL(&inventory.Config{}))
}

func testConn(t *testing.T, srv *httptest.Server) *GodaddyConnection {
	t.Helper()
	clearEnv(t)
	conn, err := NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential("the-key", "the-secret")},
		Options:     map[string]string{OptionBaseURL: srv.URL},
	})
	require.NoError(t, err)
	return conn
}

func TestGetSendsSsoKeyHeader(t *testing.T) {
	var gotAuth, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	var out struct {
		OK bool `json:"ok"`
	}
	err := testConn(t, srv).Get(context.Background(), "/v1/x", url.Values{"limit": {"5"}}, &out)
	require.NoError(t, err)
	assert.True(t, out.OK)
	assert.Equal(t, "sso-key the-key:the-secret", gotAuth)
	assert.Equal(t, "limit=5", gotQuery)
}

func TestGetRetriesRateLimit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			// Synthetic: from https://developer.godaddy.com/openapi/domains-v1.json (ErrorLimit: code, message, retryAfterSec)
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":"TOO_MANY_REQUESTS","message":"Too many requests received within interval","retryAfterSec":7}`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	var waited []time.Duration
	conn.SetSleep(func(d time.Duration) { waited = append(waited, d) })

	var out []any
	require.NoError(t, conn.Get(context.Background(), "/v1/domains", nil, &out))
	assert.Equal(t, 2, calls)
	assert.Equal(t, []time.Duration{7 * time.Second}, waited)
}

func TestGetGivesUpOnPersistentRateLimit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"code":"TOO_MANY_REQUESTS","message":"slow down","retryAfterSec":600}`))
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	var waited []time.Duration
	conn.SetSleep(func(d time.Duration) { waited = append(waited, d) })

	err := conn.Get(context.Background(), "/v1/domains", nil, nil)
	require.Error(t, err)
	assert.Equal(t, 2, calls, "the first wait uses up the whole budget")
	assert.Equal(t, []time.Duration{maxRetryWait}, waited, "a long retryAfterSec is capped")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
}

func TestGetRateLimitWithoutHintWaitsForNextWindow(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			// Synthetic: a 429 with no body and no rate-limit header.
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	var waited []time.Duration
	conn.SetSleep(func(d time.Duration) { waited = append(waited, d) })
	require.NoError(t, conn.Get(context.Background(), "/v1/domains", nil, nil))
	assert.Equal(t, []time.Duration{rateLimitFallbackWait}, waited)
}

func TestGetRateLimitTotalWaitIsBounded(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Synthetic: a server that keeps answering 429 with a 25s hint.
		w.Header().Set("Retry-After", "25")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	var waited []time.Duration
	conn.SetSleep(func(d time.Duration) { waited = append(waited, d) })
	err := conn.Get(context.Background(), "/v1/domains", nil, nil)
	require.Error(t, err)
	assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second, 10 * time.Second}, waited, "waits stop at maxRetryWait in total")
	assert.Equal(t, 4, calls)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
}

func TestGetRetriesServerErrors(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			// Synthetic: a transient 503 from the load balancer.
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	var waited []time.Duration
	conn.SetSleep(func(d time.Duration) { waited = append(waited, d) })
	require.NoError(t, conn.Get(context.Background(), "/v1/domains", nil, nil))
	assert.Equal(t, 2, calls)
	assert.Equal(t, []time.Duration{serverErrorBackoff}, waited)
}

func TestGetGivesUpOnPersistentServerError(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Synthetic: an outage that outlasts the retries.
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	var waited []time.Duration
	conn.SetSleep(func(d time.Duration) { waited = append(waited, d) })
	err := conn.Get(context.Background(), "/v1/domains", nil, nil)
	require.Error(t, err)
	assert.Equal(t, 1+maxServerErrorRetries, calls)
	assert.Equal(t, []time.Duration{serverErrorBackoff, 2 * serverErrorBackoff}, waited)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
}

func TestGetDoesNotRetryInternalServerError(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Synthetic: a 500 is an application error, not a transient gateway answer.
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	conn.SetSleep(func(time.Duration) {})
	require.Error(t, conn.Get(context.Background(), "/v1/domains", nil, nil))
	assert.Equal(t, 1, calls)
}

func TestGetRejectsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Synthetic: a body one byte over the read cap.
		_, _ = w.Write(make([]byte, maxResponseBytes+1))
	}))
	defer srv.Close()

	err := testConn(t, srv).Get(context.Background(), "/v1/domains", nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
}

func TestGetMalformedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>maintenance</html>`))
	}))
	defer srv.Close()

	var out []any
	err := testConn(t, srv).Get(context.Background(), "/v1/domains", nil, &out)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func TestGetClassifiesRefusals(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		kind   llx.ErrorKind
	}{
		// Synthetic: from https://developer.godaddy.com/en/docs/api-users/errors (401: header missing, malformed, expired or revoked)
		{"401 bad key", 401, `{"code":"UNABLE_TO_AUTHENTICATE","message":"Unable to authenticate the request"}`, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		// Synthetic: from https://forum.cloudron.io/topic/11715/godaddy-access-denied-error (403 body returned to ineligible accounts)
		{"403 domains API not granted", 403, `{"code":"ACCESS_DENIED","message":"Authenticated user is not allowed access"}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"500", 500, `{"code":"INTERNAL_SERVER_ERROR","message":"Internal server error"}`, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"503", 503, `{"code":"SERVICE_UNAVAILABLE","message":"Service unavailable"}`, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{"404 stays unclassified", 404, `{"code":"NOT_FOUND","message":"The domain was not found"}`, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"422 stays unclassified", 422, `{"code":"INVALID_BODY","message":"bad"}`, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			err := testConn(t, srv).Get(context.Background(), "/v1/domains", nil, nil)
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))

			var apiErr *APIError
			require.ErrorAs(t, err, &apiErr, "the API answer stays reachable after classification")
			assert.Equal(t, tc.status, apiErr.Status)
		})
	}
}

func TestTokenAuth(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	t.Run("a token is sent as Bearer and wins over a key and secret", func(t *testing.T) {
		clearEnv(t)
		conn, err := NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{
			Credentials: []*vault.Credential{
				vault.NewPasswordCredential("the-key", "the-secret"),
				{Type: vault.CredentialType_bearer, Secret: []byte("the-pat")},
			},
			Options: map[string]string{OptionBaseURL: srv.URL},
		})
		require.NoError(t, err)
		require.NoError(t, conn.Get(context.Background(), "/v1/domains", nil, nil))
		assert.Equal(t, "Bearer the-pat", gotAuth)
		assert.NotContains(t, conn.AccountID(), "the-pat")
	})

	t.Run("GODADDY_TOKEN alone is enough", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvToken, "env-pat")
		conn, err := NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{
			Options: map[string]string{OptionBaseURL: srv.URL},
		})
		require.NoError(t, err)
		require.NoError(t, conn.Get(context.Background(), "/v1/domains", nil, nil))
		assert.Equal(t, "Bearer env-pat", gotAuth)
	})
}

func TestRetryAfterPrecedence(t *testing.T) {
	h := http.Header{}
	assert.Equal(t, 9*time.Second, retryAfter(h, 9), "body retryAfterSec when no header")
	h.Set("RateLimit-Reset", "1399")
	assert.Equal(t, 1399*time.Second, retryAfter(h, 9), "RateLimit-Reset over the body")
	h.Set("Retry-After", "30")
	assert.Equal(t, 30*time.Second, retryAfter(h, 9), "Retry-After over everything")
	assert.Equal(t, time.Duration(0), retryAfter(http.Header{}, 0))
}

func TestGetRetriesRateLimitWithEmptyBody(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			// Synthetic: from https://developer.godaddy.com/en/docs/api-users/rate-limits ("the next request returns HTTP 429 with no response body")
			w.Header().Set("RateLimit-Limit", "600")
			w.Header().Set("RateLimit-Remaining", "0")
			w.Header().Set("RateLimit-Reset", "12")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	conn := testConn(t, srv)
	var waited []time.Duration
	conn.SetSleep(func(d time.Duration) { waited = append(waited, d) })
	require.NoError(t, conn.Get(context.Background(), "/v1/domains", nil, nil))
	assert.Equal(t, []time.Duration{12 * time.Second}, waited)
}

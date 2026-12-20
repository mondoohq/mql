// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// newTestConn returns a connection that talks to srv.
func newTestConn(srv *httptest.Server) *DockercloudConnection {
	return &DockercloudConnection{
		username: "moby",
		secret:   "placeholder",
		baseURL:  srv.URL,
		client:   srv.Client(),
	}
}

// authHandler answers the token exchange with the given bearer token.
// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/authentication-api/operation/AuthCreateAccessToken
func authHandler(t *testing.T, bearer string, calls *int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		require.Equal(t, http.MethodPost, r.Method)
		var body map[string]string
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		if body["identifier"] != "moby" || body["secret"] != "placeholder" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"message":"unauthorized","errinfo":null}`)
			return
		}
		fmt.Fprintf(w, `{"access_token":%q}`, bearer)
	}
}

func TestAuthExchangeAndBearer(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt-1", &authCalls))
	mux.HandleFunc("/v2/orgs/docker/", func(w http.ResponseWriter, r *http.Request) {
		// The access token itself must never reach a data endpoint.
		assert.Equal(t, "Bearer jwt-1", r.Header.Get("Authorization"))
		fmt.Fprint(w, `{"orgname":"docker"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := newTestConn(srv)
	for i := 0; i < 3; i++ {
		org, err := c.GetOrg(context.Background(), "docker")
		require.NoError(t, err)
		assert.Equal(t, "docker", org.Orgname)
	}
	assert.Equal(t, int32(1), authCalls, "the bearer token is reused")
}

func TestAuthRejected(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt-1", &authCalls))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := newTestConn(srv)
	c.secret = "wrong"
	_, err := c.GetOrg(context.Background(), "docker")
	require.Error(t, err)
	assert.Equal(t, http.StatusUnauthorized, StatusCode(err))
	assert.True(t, errors.Is(Classify(err), llx.ErrUnauthenticated))
}

func TestExpiredBearerIsRenewedOnce(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&authCalls, 1)
		fmt.Fprintf(w, `{"access_token":"jwt-%d"}`, n)
	})
	mux.HandleFunc("/v2/orgs/docker/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jwt-2" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"message":"unauthorized","errinfo":null}`)
			return
		}
		fmt.Fprint(w, `{"orgname":"docker"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := newTestConn(srv)
	org, err := c.GetOrg(context.Background(), "docker")
	require.NoError(t, err)
	assert.Equal(t, "docker", org.Orgname)
	assert.Equal(t, int32(2), authCalls)
}

func TestPersistent401IsNotRetriedForever(t *testing.T) {
	var authCalls, dataCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/v2/access-tokens", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&dataCalls, 1)
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"message":"unauthorized","errinfo":null}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, err := newTestConn(srv).ListAccessTokens(context.Background())
	require.Error(t, err)
	assert.Equal(t, int32(2), dataCalls)
	assert.Equal(t, int32(2), authCalls)
}

func TestGetPagedFollowsNext(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	var srvURL string
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/groups/operation/getV2OrgsByOrgNameGroups
	mux.HandleFunc("/v2/orgs/docker/groups", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "":
			assert.Equal(t, "100", r.URL.Query().Get("page_size"))
			fmt.Fprintf(w, `{"count":3,"next":"%s/v2/orgs/docker/groups?page=2&page_size=100","previous":null,
				"results":[{"id":10,"uuid":"u1","name":"owners","description":"","member_count":2,"role":"owner"},
				           {"id":11,"uuid":"u2","name":"dev","description":"Developers","member_count":5,"role":null}]}`, srvURL)
		case "2":
			fmt.Fprint(w, `{"count":3,"next":null,"previous":null,
				"results":[{"id":12,"uuid":"u3","name":"ci","description":"","member_count":0,"role":"member"}]}`)
		default:
			t.Fatalf("unexpected page %q", r.URL.Query().Get("page"))
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	teams, err := newTestConn(srv).ListOrgTeams(context.Background(), "docker")
	require.NoError(t, err)
	require.Len(t, teams, 3)
	assert.Equal(t, int64(11), teams[1].ID)
	assert.Equal(t, "Developers", teams[1].Description)
	assert.Nil(t, teams[1].Role)
	require.NotNil(t, teams[0].Role)
	assert.Equal(t, "owner", *teams[0].Role)
	assert.Equal(t, "ci", teams[2].Name)
}

// Synthetic: no target showed this; an API that keeps answering with the same
// next link must not loop.
func TestGetPagedStopsOnRepeatedNext(t *testing.T) {
	var authCalls, pageCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	var srvURL string
	mux.HandleFunc("/v2/access-tokens", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&pageCalls, 1)
		fmt.Fprintf(w, `{"count":1,"next":"%s/v2/access-tokens?page=2","results":[{"uuid":"a"}]}`, srvURL)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	tokens, err := newTestConn(srv).ListAccessTokens(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int32(2), pageCalls)
	assert.Len(t, tokens, 2)
}

// Synthetic: no target showed this; the bearer token must not follow a
// pagination link to another host.
func TestGetPagedRefusesForeignNext(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/v2/access-tokens", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"count":2,"next":"https://evil.example.com/v2/access-tokens?page=2","results":[{"uuid":"a"}]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, err := newTestConn(srv).ListAccessTokens(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "another host")
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		err  error
		kind error
	}{
		{"401", &APIError{StatusCode: 401}, llx.ErrUnauthenticated},
		{"403", &APIError{StatusCode: 403}, llx.ErrForbidden},
		{"429", &APIError{StatusCode: 429, RetryAfter: 30 * time.Second}, llx.ErrTooManyRequests},
		{"503", &APIError{StatusCode: 503}, llx.ErrTargetUnavailable},
		{"501", &APIError{StatusCode: 501}, llx.ErrNotApplicable},
		{"wrapped 403", fmt.Errorf("listing: %w", &APIError{StatusCode: 403}), llx.ErrForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.True(t, errors.Is(Classify(tc.err), tc.kind))
		})
	}

	// A transport error and a 404 are not refusals and stay unclassified.
	transport := errors.New("connection reset")
	assert.Same(t, transport, Classify(transport))
	notFound := &APIError{StatusCode: 404}
	assert.Equal(t, error(notFound), Classify(notFound))
	assert.Nil(t, Classify(nil))
}

func TestRateLimitRetryAfter(t *testing.T) {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/rate-limiting
	// and the audit log 429 body in https://docs.docker.com/reference/api/hub/latest/#tag/audit-logs/operation/AuditLogs_ListAuditLogs
	mux.HandleFunc("/v2/auditlogs/docker", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "42")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"detail":"Rate limit exceeded","error":false}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	waits := stubSleep(t)
	_, err := newTestConn(srv).ListAuditLogs(context.Background(), "docker", time.Now().Add(-time.Hour), time.Now())
	require.Error(t, err)
	// One wait of 42s fits the 60s budget, a second would not.
	assert.Equal(t, []time.Duration{42 * time.Second}, *waits)
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, 42*time.Second, apiErr.RetryAfter)
	assert.Equal(t, "Rate limit exceeded", apiErr.Message)
	assert.True(t, errors.Is(Classify(err), llx.ErrTooManyRequests))
}

func TestErrorMessage(t *testing.T) {
	// Synthetic: from the error schema in https://docs.docker.com/reference/api/hub/latest/
	assert.Equal(t, "permission denied", errorMessage([]byte(`{"message":"permission denied","errinfo":null}`)))
	assert.Equal(t, "Incorrect authentication credentials", errorMessage([]byte(`{"detail":"Incorrect authentication credentials","login_2fa_token":null}`)))
	assert.Equal(t, "", errorMessage([]byte(`<html>bad gateway</html>`)))
	// Synthetic: from the Error schema in https://docs.docker.com/reference/api/ai-governance/latest/
	assert.Equal(t, "permission_denied: the org is not entitled to use governance",
		errorMessage([]byte(`{"error":{"code":"permission_denied","message":"the org is not entitled to use governance"}}`)))
	assert.Equal(t, "not_found", errorMessage([]byte(`{"error":{"code":"not_found"}}`)))
}

func TestParseRetryAfter(t *testing.T) {
	assert.Equal(t, 5*time.Second, parseRetryAfter("5"))
	assert.Equal(t, time.Duration(0), parseRetryAfter(""))
	assert.Equal(t, time.Duration(0), parseRetryAfter("Wed, 21 Oct 2015 07:28:00 GMT"))
	assert.Equal(t, time.Duration(0), parseRetryAfter("-3"))
}

// stubSleep replaces the retry wait for the test and records each wait.
func stubSleep(t *testing.T) *[]time.Duration {
	t.Helper()
	var mu sync.Mutex
	waits := []time.Duration{}
	orig := sleep
	sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		waits = append(waits, d)
		return ctx.Err()
	}
	t.Cleanup(func() { sleep = orig })
	return &waits
}

// sequenceServer answers /v2/orgs/docker/ with the statuses in order, then
// with 200, and counts the calls.
func sequenceServer(t *testing.T, header http.Header, statuses ...int) (*httptest.Server, *int32) {
	var authCalls, calls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/v2/orgs/docker/", func(w http.ResponseWriter, r *http.Request) {
		n := int(atomic.AddInt32(&calls, 1))
		if n <= len(statuses) {
			for k, v := range header {
				w.Header()[k] = v
			}
			w.WriteHeader(statuses[n-1])
			fmt.Fprint(w, `{"message":"try again"}`)
			return
		}
		fmt.Fprint(w, `{"orgname":"docker"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestRetry(t *testing.T) {
	t.Run("429 then 200 waits the Retry-After", func(t *testing.T) {
		// Synthetic: a rate-limited request that succeeds on the next attempt; no target showed this.
		waits := stubSleep(t)
		srv, calls := sequenceServer(t, http.Header{"Retry-After": {"7"}}, http.StatusTooManyRequests)
		org, err := newTestConn(srv).GetOrg(context.Background(), "docker")
		require.NoError(t, err)
		assert.Equal(t, "docker", org.Orgname)
		assert.Equal(t, int32(2), *calls)
		assert.Equal(t, []time.Duration{7 * time.Second}, *waits)
	})

	t.Run("503 then 200 backs off", func(t *testing.T) {
		// Synthetic: a transient server error; no target showed this.
		waits := stubSleep(t)
		srv, calls := sequenceServer(t, nil, http.StatusServiceUnavailable)
		_, err := newTestConn(srv).GetOrg(context.Background(), "docker")
		require.NoError(t, err)
		assert.Equal(t, int32(2), *calls)
		assert.Equal(t, []time.Duration{retryBaseDelay}, *waits)
	})

	t.Run("5xx gives up after two retries", func(t *testing.T) {
		// Synthetic: a gateway that keeps failing; no target showed this.
		waits := stubSleep(t)
		srv, calls := sequenceServer(t, nil, http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusBadGateway, http.StatusBadGateway)
		_, err := newTestConn(srv).GetOrg(context.Background(), "docker")
		require.Error(t, err)
		assert.Equal(t, http.StatusBadGateway, StatusCode(err))
		assert.Equal(t, int32(3), *calls)
		assert.Equal(t, []time.Duration{retryBaseDelay, 2 * retryBaseDelay}, *waits)
	})

	t.Run("429 gives up once the waits pass the cap", func(t *testing.T) {
		// Synthetic: a rate limit that does not lift; no target showed this.
		waits := stubSleep(t)
		srv, calls := sequenceServer(t, http.Header{"Retry-After": {"25"}},
			http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests)
		_, err := newTestConn(srv).GetOrg(context.Background(), "docker")
		require.Error(t, err)
		assert.Equal(t, http.StatusTooManyRequests, StatusCode(err))
		assert.Equal(t, int32(3), *calls)
		assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, *waits)
	})

	t.Run("other errors are not retried", func(t *testing.T) {
		// Synthetic: a 404 and a 500 are answers, not transient refusals.
		for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
			waits := stubSleep(t)
			srv, calls := sequenceServer(t, nil, status, status)
			_, err := newTestConn(srv).GetOrg(context.Background(), "docker")
			require.Error(t, err)
			assert.Equal(t, int32(1), *calls, status)
			assert.Empty(t, *waits)
		}
	})
}

func TestRetryAfterRateLimitReset(t *testing.T) {
	// Synthetic: a 429 that names its reset only in X-RateLimit-Reset.
	h := http.Header{}
	h.Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(10*time.Second).Unix(), 10))
	d := retryAfter(h)
	assert.Greater(t, d, 8*time.Second)
	assert.LessOrEqual(t, d, 10*time.Second)
	// Retry-After wins over the reset epoch.
	h.Set("Retry-After", "3")
	assert.Equal(t, 3*time.Second, retryAfter(h))
	assert.Equal(t, time.Duration(0), retryAfter(http.Header{}))
}

// captureLog redirects the global logger for the test.
func captureLog(t *testing.T) *strings.Builder {
	var buf strings.Builder
	orig := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = orig })
	return &buf
}

// Synthetic: no target showed this; an API that hands out a new next link on
// every page stops at the page limit and says the list is incomplete.
func TestGetPagedWarnsAtPageLimit(t *testing.T) {
	logs := captureLog(t)
	var authCalls, pageCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	var srvURL string
	mux.HandleFunc("/v2/access-tokens", func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&pageCalls, 1)
		fmt.Fprintf(w, `{"next":"%s/v2/access-tokens?page=%d","results":[{"uuid":"a"}]}`, srvURL, n+1)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	tokens, err := newTestConn(srv).ListAccessTokens(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int32(maxPages), pageCalls)
	assert.Len(t, tokens, maxPages)
	assert.Contains(t, logs.String(), "page limit")
}

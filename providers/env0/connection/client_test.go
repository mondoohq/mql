// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func testConnection(t *testing.T, url string) *Env0Connection {
	t.Helper()
	conf := &inventory.Config{
		Options:     map[string]string{OptionAPIEndpoint: url, OptionOrganizationID: "org-1"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("u", "p")},
	}
	conn, err := NewEnv0Connection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	// Short backoff so retried statuses fail fast; a Retry-After beyond the
	// budget is not waited for.
	conn.retryBase = time.Millisecond
	conn.retryBudget = 50 * time.Millisecond
	return conn
}

// Synthetic: basic auth per https://docs.envzero.com/api-reference/organization/list-organizations.md
// (securitySchemes.env0_API_Key: key ID as user name, secret as password).
func TestGetSendsBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "u" || pass != "p" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		assert.Equal(t, "application/json", r.Header.Get("Accept"))
		fmt.Fprint(w, `[{"id":"p1","name":"Production"}]`)
	}))
	defer srv.Close()

	conn := testConnection(t, srv.URL)
	var out []struct {
		ID string `json:"id"`
	}
	require.NoError(t, conn.Get(context.Background(), "/projects", nil, &out))
	assert.Equal(t, "p1", out[0].ID)
}

// sequenceServer answers each request with the next status of the sequence,
// and 200 with an empty list once the sequence is used up.
func sequenceServer(t *testing.T, header map[string]string, statuses ...int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		if n <= len(statuses) {
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(statuses[n-1])
			fmt.Fprint(w, `{"message":"try later"}`)
			return
		}
		fmt.Fprint(w, `[]`)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// Synthetic: env0 rate limits API keys (1000 requests per 60 seconds) and
// answers 429; no target showed this.
func TestRetry(t *testing.T) {
	t.Run("429 then 200", func(t *testing.T) {
		srv, calls := sequenceServer(t, nil, http.StatusTooManyRequests)
		var out []any
		require.NoError(t, testConnection(t, srv.URL).Get(context.Background(), "/x", nil, &out))
		assert.Equal(t, int32(2), calls.Load())
	})

	t.Run("503 then 200", func(t *testing.T) {
		srv, calls := sequenceServer(t, nil, http.StatusServiceUnavailable)
		var out []any
		require.NoError(t, testConnection(t, srv.URL).Get(context.Background(), "/x", nil, &out))
		assert.Equal(t, int32(2), calls.Load())
	})

	t.Run("gateway errors give up after two retries", func(t *testing.T) {
		srv, calls := sequenceServer(t, nil, http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusServiceUnavailable, http.StatusServiceUnavailable)
		err := testConnection(t, srv.URL).Get(context.Background(), "/x", nil, nil)
		require.Error(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, statusOf(err))
		assert.Equal(t, int32(3), calls.Load())
	})

	t.Run("other errors are not retried", func(t *testing.T) {
		srv, calls := sequenceServer(t, nil, http.StatusInternalServerError)
		require.Error(t, testConnection(t, srv.URL).Get(context.Background(), "/x", nil, nil))
		assert.Equal(t, int32(1), calls.Load())
	})

	t.Run("retry-after is honoured", func(t *testing.T) {
		srv, calls := sequenceServer(t, map[string]string{"Retry-After": "1"}, http.StatusTooManyRequests)
		conn := testConnection(t, srv.URL)
		conn.retryBudget = 5 * time.Second
		start := time.Now()
		require.NoError(t, conn.Get(context.Background(), "/x", nil, nil))
		assert.GreaterOrEqual(t, time.Since(start), time.Second)
		assert.Equal(t, int32(2), calls.Load())
	})

	t.Run("retry-after beyond the budget gives up", func(t *testing.T) {
		srv, calls := sequenceServer(t, map[string]string{"Retry-After": "30"}, http.StatusTooManyRequests)
		err := testConnection(t, srv.URL).Get(context.Background(), "/x", nil, nil)
		require.Error(t, err)
		assert.Equal(t, int32(1), calls.Load())
		assert.True(t, errors.Is(Classify(err), llx.ErrTooManyRequests))
	})

	t.Run("persistent 429 stops at the budget", func(t *testing.T) {
		srv, calls := sequenceServer(t, nil, slicesRepeat(http.StatusTooManyRequests, 100)...)
		require.Error(t, testConnection(t, srv.URL).Get(context.Background(), "/x", nil, nil))
		// Backoff 1, 2, 4, 8, 16 ms fits the 50 ms budget, 32 ms more does not.
		assert.Equal(t, int32(6), calls.Load())
	})
}

func slicesRepeat(v, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = v
	}
	return out
}

// Synthetic: both Retry-After forms of RFC 9110 section 10.2.3.
func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, 30*time.Second, parseRetryAfter("30", now))
	assert.Equal(t, 90*time.Second, parseRetryAfter("Fri, 18 Dec 2026 12:01:30 GMT", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("Fri, 18 Dec 2026 11:59:00 GMT", now), "a past date")
	assert.Equal(t, time.Duration(0), parseRetryAfter("", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("soon", now))
}

// Synthetic: status codes env0 documents for refusals and its 1K/60s rate
// limit, https://docs.envzero.com/api-reference/organization/list-organizations.md
func TestClassify(t *testing.T) {
	statusSrv := func(status int, header map[string]string, body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
	}

	cases := []struct {
		status int
		header map[string]string
		kind   error
	}{
		{http.StatusUnauthorized, nil, llx.ErrUnauthenticated},
		{http.StatusForbidden, nil, llx.ErrForbidden},
		{http.StatusTooManyRequests, map[string]string{"Retry-After": "30"}, llx.ErrTooManyRequests},
		{http.StatusServiceUnavailable, nil, llx.ErrTargetUnavailable},
	}
	for _, tc := range cases {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			srv := statusSrv(tc.status, tc.header, `{"message":"nope"}`)
			defer srv.Close()
			conn := testConnection(t, srv.URL)
			err := conn.Get(context.Background(), "/api-keys", nil, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "nope")
			classified := Classify(err)
			assert.True(t, errors.Is(classified, tc.kind), "got %v", classified)
		})
	}

	t.Run("retry-after is carried", func(t *testing.T) {
		srv := statusSrv(http.StatusTooManyRequests, map[string]string{"Retry-After": "30"}, "")
		defer srv.Close()
		err := testConnection(t, srv.URL).Get(context.Background(), "/x", nil, nil)
		var apiErr *APIError
		require.True(t, errors.As(err, &apiErr))
		assert.Equal(t, 30*time.Second, apiErr.RetryAfter)
	})

	t.Run("404 stays unclassified", func(t *testing.T) {
		srv := statusSrv(http.StatusNotFound, nil, "")
		defer srv.Close()
		err := testConnection(t, srv.URL).Get(context.Background(), "/x", nil, nil)
		assert.True(t, IsNotFound(err))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(err)))
	})
}

// Synthetic: a transport error is not a refusal; no target showed this.
func TestClassifyIgnoresTransportErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	err := testConnection(t, url).Get(context.Background(), "/x", nil, nil)
	require.Error(t, err)
	assert.False(t, IsNotFound(err))
	assert.Equal(t, err, Classify(err), "a transport error is returned unclassified")
}

// Synthetic: limit/offset pagination of
// https://docs.envzero.com/api-reference/environments/list-environments.md
func TestGetOffsetPaged(t *testing.T) {
	type rec struct {
		ID string `json:"id"`
	}
	idOf := func(r *rec) string { return r.ID }

	t.Run("walks pages until a short page", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "100", r.URL.Query().Get("limit"))
			assert.Equal(t, "org-1", r.URL.Query().Get("organizationId"))
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			n := 100
			if offset >= 200 {
				n = 3
			}
			_, _ = w.Write([]byte("["))
			for i := 0; i < n; i++ {
				if i > 0 {
					_, _ = w.Write([]byte(","))
				}
				fmt.Fprintf(w, `{"id":"e%d"}`, offset+i)
			}
			_, _ = w.Write([]byte("]"))
		}))
		defer srv.Close()

		q := map[string][]string{"organizationId": {"org-1"}}
		recs, err := GetOffsetPaged(context.Background(), testConnection(t, srv.URL), "/environments", q, idOf)
		require.NoError(t, err)
		assert.Len(t, recs, 203)
		assert.Equal(t, "e202", recs[202].ID)
	})

	t.Run("stops when the offset is ignored", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			_, _ = w.Write([]byte("["))
			for i := 0; i < 100; i++ {
				if i > 0 {
					_, _ = w.Write([]byte(","))
				}
				fmt.Fprintf(w, `{"id":"e%d"}`, i)
			}
			_, _ = w.Write([]byte("]"))
		}))
		defer srv.Close()

		recs, err := GetOffsetPaged(context.Background(), testConnection(t, srv.URL), "/environments", nil, idOf)
		require.NoError(t, err)
		assert.Len(t, recs, 100, "the repeated first page is not collected again")
		assert.Equal(t, int32(2), calls.Load())
	})
}

// Synthetic: an endpoint that ignores the page size and never ends; no
// target showed this.
func TestPagingStopsWithErrorAtPageCap(t *testing.T) {
	old := maxPages
	maxPages = 3
	t.Cleanup(func() { maxPages = old })

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.URL.Path == "/teams" {
			fmt.Fprintf(w, `{"teams":[{"id":"t%d"}],"nextPageKey":"k%d"}`, n, n)
			return
		}
		_, _ = w.Write([]byte("["))
		for i := 0; i < pageLimit; i++ {
			if i > 0 {
				_, _ = w.Write([]byte(","))
			}
			fmt.Fprintf(w, `{"id":"e%d-%d"}`, n, i)
		}
		_, _ = w.Write([]byte("]"))
	}))
	defer srv.Close()
	conn := testConnection(t, srv.URL)

	type rec struct {
		ID string `json:"id"`
	}
	_, err := GetOffsetPaged(context.Background(), conn, "/environments", nil, func(r *rec) string { return r.ID })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "more than 3 pages")

	_, err = GetKeyPaged[rec](context.Background(), conn, "/teams", nil, "teams")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "more than 3 pages")
}

// Synthetic: a body larger than the read limit; no target showed this.
func TestOversizedBodyIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, maxBodyBytes+1))
	}))
	defer srv.Close()
	err := testConnection(t, srv.URL).Get(context.Background(), "/x", nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
}

// Synthetic: both response shapes of
// https://docs.envzero.com/api-reference/teams/list-teams.md
// (TeamApi.GetTeams.Response is a bare array or {teams, nextPageKey}).
func TestGetKeyPaged(t *testing.T) {
	type rec struct {
		ID string `json:"id"`
	}

	t.Run("bare array", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `[{"id":"t1"},{"id":"t2"}]`)
		}))
		defer srv.Close()
		recs, err := GetKeyPaged[rec](context.Background(), testConnection(t, srv.URL), "/teams/organizations/org-1", nil, "teams")
		require.NoError(t, err)
		assert.Equal(t, []rec{{"t1"}, {"t2"}}, recs)
	})

	t.Run("envelope with next page key", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Query().Get("offset") {
			case "":
				fmt.Fprint(w, `{"teams":[{"id":"t1"}],"nextPageKey":"k1"}`)
			case "k1":
				fmt.Fprint(w, `{"teams":[{"id":"t2"}]}`)
			default:
				t.Errorf("unexpected offset %q", r.URL.Query().Get("offset"))
			}
		}))
		defer srv.Close()
		recs, err := GetKeyPaged[rec](context.Background(), testConnection(t, srv.URL), "/teams/organizations/org-1", nil, "teams")
		require.NoError(t, err)
		assert.Equal(t, []rec{{"t1"}, {"t2"}}, recs)
	})

	t.Run("repeated key stops", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			fmt.Fprint(w, `{"teams":[{"id":"t1"}],"nextPageKey":"same"}`)
		}))
		defer srv.Close()
		recs, err := GetKeyPaged[rec](context.Background(), testConnection(t, srv.URL), "/teams/organizations/org-1", nil, "teams")
		require.NoError(t, err)
		assert.Len(t, recs, 2)
		assert.Equal(t, int32(2), calls.Load())
	})

	t.Run("malformed body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `"not a page"`)
		}))
		defer srv.Close()
		_, err := GetKeyPaged[rec](context.Background(), testConnection(t, srv.URL), "/teams/organizations/org-1", nil, "teams")
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrMalformedData))
	})
}

// Synthetic: the custom flow assignment lookup is a POST that only reads,
// https://docs.envzero.com/api-reference/custom-flow/get-custom-flow-assignments.md
func TestPostSendsJSONBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		var body []map[string]string
		require.NoError(t, jsonDecode(r, &body))
		assert.Equal(t, "PROJECT", body[0]["scope"])
		fmt.Fprint(w, `[]`)
	}))
	defer srv.Close()

	var out []any
	err := testConnection(t, srv.URL).Post(context.Background(), "/custom-flow/get-assignments",
		[]map[string]string{{"scope": "PROJECT", "scopeId": "p1"}}, &out)
	require.NoError(t, err)
}

func TestErrorMessage(t *testing.T) {
	assert.Equal(t, "boom", errorMessage([]byte(`{"message":"boom"}`)))
	assert.Equal(t, `["a","b"]`, errorMessage([]byte(`{"message":["a","b"]}`)))
	assert.Equal(t, "plain text", errorMessage([]byte("plain text")))
}

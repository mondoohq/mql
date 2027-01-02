// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// testConn returns a connection to an httptest server, without the
// organization lookup NewPlanetscaleConnection does.
func testConn(t *testing.T, h http.Handler) *PlanetscaleConnection {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &PlanetscaleConnection{
		organization: "acme",
		tokenID:      testTokenID,
		token:        testTokenValue,
		baseURL:      srv.URL,
		client:       srv.Client(),
	}
}

func TestAuthorizationHeader(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (securitySchemes.service_token);
	// a token with an ID is sent as `<id>:<token>`, one without as a bearer token.
	var got string
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		fmt.Fprint(w, `{}`)
	}))

	var out map[string]any
	require.NoError(t, c.Get(context.Background(), "/organizations/acme", nil, &out))
	assert.Equal(t, testTokenID+":"+testTokenValue, got)

	c.tokenID = ""
	require.NoError(t, c.Get(context.Background(), "/organizations/acme", nil, &out))
	assert.Equal(t, "Bearer "+testTokenValue, got)
}

func TestGetPagedWalksEveryPage(t *testing.T) {
	// Synthetic: page envelope from https://api.planetscale.com/v1/openapi-spec (list_databases).
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		switch r.URL.Query().Get("page") {
		case "1":
			fmt.Fprint(w, `{"type":"list","current_page":1,"next_page":2,"data":[{"name":"a"},{"name":"b"}]}`)
		case "2":
			fmt.Fprint(w, `{"type":"list","current_page":2,"next_page":null,"data":[{"name":"c"}]}`)
		default:
			t.Errorf("unexpected page %q", r.URL.Query().Get("page"))
		}
	}))

	dbs, err := GetPaged[Database](context.Background(), c, "/organizations/acme/databases", nil)
	require.NoError(t, err)
	require.Len(t, dbs, 3)
	assert.Equal(t, "c", dbs[2].Name)
}

func TestGetPagedStopsOnStuckPage(t *testing.T) {
	// Synthetic: a server that keeps answering next_page=1; no target showed this.
	var calls int32
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		fmt.Fprint(w, `{"current_page":1,"next_page":1,"data":[{"name":"a"}]}`)
	}))

	_, err := GetPaged[Database](context.Background(), c, "/organizations/acme/databases", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not advance")
	assert.Equal(t, int32(1), atomic.LoadInt32(&calls))
}

func TestClassify(t *testing.T) {
	// Synthetic: error envelope {code, message} from https://api.planetscale.com/v1/openapi-spec.
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, llx.ErrUnauthenticated},
		{http.StatusForbidden, llx.ErrForbidden},
		{http.StatusServiceUnavailable, llx.ErrTargetUnavailable},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, `{"code":"x","message":"nope"}`)
			}))
			var out map[string]any
			err := c.Get(context.Background(), "/organizations/acme/audit-log", nil, &out)
			require.Error(t, err)
			assert.ErrorIs(t, Classify(err, "read_audit_logs"), tc.want)
		})
	}

	t.Run("404 stays unclassified", func(t *testing.T) {
		err := &APIError{StatusCode: http.StatusNotFound, Path: "/x"}
		assert.Same(t, error(err), Classify(err))
		assert.True(t, IsNotFound(err))
		assert.False(t, IsForbidden(err))
	})

	t.Run("transport error is not a refusal", func(t *testing.T) {
		err := fmt.Errorf("planetscale API /x: %w", errors.New("connection refused"))
		assert.False(t, IsForbidden(err))
		assert.Same(t, err, Classify(err))
	})
}

func TestRetryOnTooManyRequests(t *testing.T) {
	// Synthetic: a 429 with Retry-After followed by success; no target showed this.
	var calls int32
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"name":"acme"}`)
	}))

	var org Organization
	require.NoError(t, c.Get(context.Background(), "/organizations/acme", nil, &org))
	assert.Equal(t, "acme", org.Name)
	assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
}

// fastRetries shortens the backoff for the duration of a test.
func fastRetries(t *testing.T) {
	t.Helper()
	old := retryBaseDelay
	retryBaseDelay = time.Millisecond
	t.Cleanup(func() { retryBaseDelay = old })
}

func TestRetryOnServerErrors(t *testing.T) {
	fastRetries(t)
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			// Synthetic: one transient gateway error, then success; no target showed this.
			var calls int32
			c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if atomic.AddInt32(&calls, 1) == 1 {
					w.WriteHeader(status)
					return
				}
				fmt.Fprint(w, `{"name":"acme"}`)
			}))
			var org Organization
			require.NoError(t, c.Get(context.Background(), "/organizations/acme", nil, &org))
			assert.Equal(t, "acme", org.Name)
			assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
		})
	}
}

func TestRetryOnServerErrorsGivesUp(t *testing.T) {
	fastRetries(t)
	// Synthetic: a server that keeps answering 503.
	var calls int32
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	var out map[string]any
	err := c.Get(context.Background(), "/organizations/acme", nil, &out)
	require.Error(t, err)
	assert.ErrorIs(t, Classify(err), llx.ErrTargetUnavailable)
	assert.Equal(t, int32(1+maxServerErrorRetries), atomic.LoadInt32(&calls))
}

func TestNoRetryOnInternalServerError(t *testing.T) {
	fastRetries(t)
	// Synthetic: a 500 is not a gateway error and is not retried.
	var calls int32
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	var out map[string]any
	require.Error(t, c.Get(context.Background(), "/organizations/acme", nil, &out))
	assert.Equal(t, int32(1), atomic.LoadInt32(&calls))
}

func TestRetryHonoursRetryAfter(t *testing.T) {
	fastRetries(t)
	// Synthetic: a 429 asking for one second; the backoff alone would wait 1ms.
	var calls int32
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"name":"acme"}`)
	}))
	start := time.Now()
	var org Organization
	require.NoError(t, c.Get(context.Background(), "/organizations/acme", nil, &org))
	assert.GreaterOrEqual(t, time.Since(start), time.Second)
}

func TestRateLimitRetriesGiveUp(t *testing.T) {
	fastRetries(t)
	// Synthetic: a server that keeps answering 429 without Retry-After.
	var calls int32
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	var out map[string]any
	err := c.Get(context.Background(), "/organizations/acme", nil, &out)
	require.Error(t, err)
	assert.ErrorIs(t, Classify(err), llx.ErrTooManyRequests)
	assert.Equal(t, int32(1+maxRateLimitRetries), atomic.LoadInt32(&calls))
}

func TestResponseBodyIsBounded(t *testing.T) {
	// Synthetic: a body past the cap is refused, not read whole.
	old := maxBodySize
	maxBodySize = 16
	t.Cleanup(func() { maxBodySize = old })
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"name":"a-name-longer-than-sixteen-bytes"}`)
	}))
	var org Organization
	err := c.Get(context.Background(), "/organizations/acme", nil, &org)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "larger than")
}

func TestRetryAfterTooLongIsClassified(t *testing.T) {
	// Synthetic: a Retry-After beyond maxRetryWait is not waited out.
	c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	var out map[string]any
	err := c.Get(context.Background(), "/organizations/acme", nil, &out)
	require.Error(t, err)
	assert.ErrorIs(t, Classify(err), llx.ErrTooManyRequests)
}

func TestAuditLogWindow(t *testing.T) {
	now := time.Now().UTC()
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }

	t.Run("stops at the window", func(t *testing.T) {
		// Synthetic: cursor envelope from https://api.planetscale.com/v1/openapi-spec (list_audit_logs).
		c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Query().Get("starting_after") {
			case "":
				fmt.Fprintf(w, `{"has_next":true,"cursor_end":"e2","data":[{"id":"e1","created_at":%q},{"id":"e2","created_at":%q}]}`, ts(time.Hour), ts(48*time.Hour))
			case "e2":
				fmt.Fprintf(w, `{"has_next":true,"cursor_end":"e4","data":[{"id":"e3","created_at":%q},{"id":"e4","created_at":%q}]}`, ts(72*time.Hour), ts(30*24*time.Hour))
			default:
				t.Errorf("read past the window: starting_after=%q", r.URL.Query().Get("starting_after"))
			}
		}))
		entries, truncated, err := c.AuditLog(context.Background(), AuditLogWindow{Since: now.Add(-7 * 24 * time.Hour), Max: 1000})
		require.NoError(t, err)
		assert.False(t, truncated)
		ids := []string{}
		for _, e := range entries {
			ids = append(ids, e.ID)
		}
		assert.Equal(t, []string{"e1", "e2", "e3"}, ids)
	})

	t.Run("caps at max", func(t *testing.T) {
		// Synthetic: more entries than Max on the first page.
		c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"has_next":true,"cursor_end":"e3","data":[{"id":"e1","created_at":%q},{"id":"e2","created_at":%q},{"id":"e3","created_at":%q}]}`, ts(time.Minute), ts(2*time.Minute), ts(3*time.Minute))
		}))
		entries, truncated, err := c.AuditLog(context.Background(), AuditLogWindow{Since: now.Add(-time.Hour), Max: 2})
		require.NoError(t, err)
		assert.Len(t, entries, 2)
		assert.True(t, truncated, "an unread entry within the window remains")
	})

	t.Run("cap on the last entry of the window is not truncated", func(t *testing.T) {
		// Synthetic: the entry after the cap is older than the window.
		c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"has_next":true,"cursor_end":"e3","data":[{"id":"e1","created_at":%q},{"id":"e2","created_at":%q},{"id":"e3","created_at":%q}]}`, ts(time.Minute), ts(2*time.Minute), ts(2*time.Hour))
		}))
		entries, truncated, err := c.AuditLog(context.Background(), AuditLogWindow{Since: now.Add(-time.Hour), Max: 2})
		require.NoError(t, err)
		assert.Len(t, entries, 2)
		assert.False(t, truncated)
	})

	t.Run("cap at the end of a page with a next page is truncated", func(t *testing.T) {
		// Synthetic: the cap falls on a page's last entry and has_next is set.
		c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"has_next":true,"cursor_end":"e2","data":[{"id":"e1","created_at":%q},{"id":"e2","created_at":%q}]}`, ts(time.Minute), ts(2*time.Minute))
		}))
		_, truncated, err := c.AuditLog(context.Background(), AuditLogWindow{Since: now.Add(-time.Hour), Max: 2})
		require.NoError(t, err)
		assert.True(t, truncated)
	})

	t.Run("stuck cursor errors", func(t *testing.T) {
		// Synthetic: a server that hands back the same cursor; no target showed this.
		c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"has_next":true,"cursor_end":"e1","data":[{"id":"e1","created_at":%q}]}`, ts(time.Minute))
		}))
		_, _, err := c.AuditLog(context.Background(), AuditLogWindow{Since: now.Add(-time.Hour), Max: 1000})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not advance")
	})

	t.Run("cursor cycle errors", func(t *testing.T) {
		// Synthetic: cursors that alternate between two values; no target showed this.
		c := testConn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next := "a"
			if r.URL.Query().Get("starting_after") == "a" {
				next = "b"
			}
			fmt.Fprintf(w, `{"has_next":true,"cursor_end":%q,"data":[{"id":"e1","created_at":%q}]}`, next, ts(time.Minute))
		}))
		_, _, err := c.AuditLog(context.Background(), AuditLogWindow{Since: now.Add(-time.Hour), Max: 1000})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not advance")
	})
}

func TestParseRetryAfter(t *testing.T) {
	assert.Equal(t, 5*time.Second, parseRetryAfter("5"))
	assert.Equal(t, time.Duration(0), parseRetryAfter(""))
	assert.Equal(t, time.Duration(0), parseRetryAfter("soon"))
}

// Synthetic: a 500 or a 502 gives the user nothing to act on.
func TestClassifyServerErrors(t *testing.T) {
	for _, code := range []int{500, 502} {
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(&APIError{StatusCode: code})), code)
	}
}

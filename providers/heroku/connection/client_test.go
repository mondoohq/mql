// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	heroku "github.com/heroku/heroku-go/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestMain(m *testing.M) {
	retryBaseBackoff = time.Millisecond
	os.Exit(m.Run())
}

// appJSON is one record of `GET /apps`.
// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#app-list
func appJSON(id, name string) string {
	return fmt.Sprintf(`{"acm":false,"archived_at":null,"buildpack_provided_description":"Ruby/Rack",`+
		`"build_stack":{"id":"01234567-89ab-cdef-0123-456789abcdef","name":"heroku-24"},`+
		`"created_at":"2012-01-01T12:00:00Z","id":%q,"git_url":"https://git.heroku.com/example.git",`+
		`"maintenance":false,"name":%q,"owner":{"email":"username@example.com","id":"01234567-89ab-cdef-0123-456789abcdef"},`+
		`"region":{"id":"01234567-89ab-cdef-0123-456789abcdef","name":"us"},"released_at":"2012-01-01T12:00:00Z",`+
		`"stack":{"id":"01234567-89ab-cdef-0123-456789abcdef","name":"heroku-24"},"updated_at":"2012-01-01T12:00:00Z",`+
		`"web_url":"https://example.herokuapp.com/"}`, id, name)
}

// Synthetic: the Range / Next-Range protocol from
// https://devcenter.heroku.com/articles/platform-api-reference#ranges; no
// account was available to page through.
func TestRangeTransportFollowsNextRange(t *testing.T) {
	var ranges []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer test-key", r.Header.Get("Authorization"))
		ranges = append(ranges, r.Header.Get("Range"))
		switch r.Header.Get("Range") {
		case "":
			w.Header().Set("Next-Range", "]app-2..; max=2")
			w.WriteHeader(http.StatusPartialContent)
			fmt.Fprintf(w, "[%s,%s]", appJSON("id-1", "app-1"), appJSON("id-2", "app-2"))
		case "]app-2..; max=2":
			w.Header().Set("Next-Range", "]app-4..; max=2")
			w.WriteHeader(http.StatusPartialContent)
			fmt.Fprintf(w, "[%s,%s]", appJSON("id-3", "app-3"), appJSON("id-4", "app-4"))
		case "]app-4..; max=2":
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "[%s]", appJSON("id-5", "app-5"))
		default:
			t.Errorf("unexpected Range %q", r.Header.Get("Range"))
		}
	}))
	defer srv.Close()

	svc := NewService(srv.URL, "test-key", nil)
	apps, err := svc.AppList(context.Background(), nil)
	require.NoError(t, err)

	names := []string{}
	for _, a := range apps {
		names = append(names, a.Name)
	}
	assert.Equal(t, []string{"app-1", "app-2", "app-3", "app-4", "app-5"}, names)
	assert.Equal(t, []string{"", "]app-2..; max=2", "]app-4..; max=2"}, ranges)
	assert.Equal(t, "heroku-24", apps[4].Stack.Name)
}

// Synthetic: a 206 that ends without a Next-Range is the last page.
func TestRangeTransportPartialWithoutNextRange(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusPartialContent)
		fmt.Fprintf(w, "[%s]", appJSON("id-1", "app-1"))
	}))
	defer srv.Close()

	apps, err := NewService(srv.URL, "k", nil).AppList(context.Background(), nil)
	require.NoError(t, err)
	assert.Len(t, apps, 1)
	assert.Equal(t, 1, calls)
}

// Synthetic: a server that hands out the same Next-Range again must not loop
// the client forever.
func TestRangeTransportStuckCursor(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Next-Range", "]app-1..; max=1")
		w.WriteHeader(http.StatusPartialContent)
		fmt.Fprintf(w, "[%s]", appJSON("id-1", "app-1"))
	}))
	defer srv.Close()

	_, err := NewService(srv.URL, "k", nil).AppList(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "same Next-Range twice")
	assert.Equal(t, 2, calls)
}

// Synthetic: an object answer (an info call) is not touched.
func TestRangeTransportLeavesSingleObjects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, appJSON("id-1", "app-1"))
	}))
	defer srv.Close()

	app, err := NewService(srv.URL, "k", nil).AppInfo(context.Background(), "app-1")
	require.NoError(t, err)
	assert.Equal(t, "id-1", app.ID)
}

// Synthetic: a later page that fails fails the whole list with that page's
// status, instead of being decoded as a list.
func TestRangeTransportFailedLaterPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "" {
			w.Header().Set("Next-Range", "]app-1..; max=1")
			w.WriteHeader(http.StatusPartialContent)
			fmt.Fprintf(w, "[%s]", appJSON("id-1", "app-1"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"id":"forbidden","message":"no"}`)
	}))
	defer srv.Close()

	_, err := NewService(srv.URL, "k", nil).AppList(context.Background(), nil)
	require.Error(t, err)
	assert.Equal(t, http.StatusForbidden, StatusCode(err))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(Classify(err)))
}

// Synthetic: ListRange asks for 1,000 records a page; an endpoint that
// refuses the range is asked again without it.
func TestRangeTransportListRange(t *testing.T) {
	var ranges []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ranges = append(ranges, r.Header.Get("Range"))
		if strings.HasPrefix(r.URL.Path, "/stacks") && r.Header.Get("Range") != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"id":"bad_request","message":"Invalid range"}`)
			return
		}
		fmt.Fprintf(w, "[%s]", appJSON("id-1", "app-1"))
	}))
	defer srv.Close()

	svc := NewService(srv.URL, "k", nil)
	_, err := svc.AppList(context.Background(), ListRange())
	require.NoError(t, err)
	_, err = svc.StackList(context.Background(), ListRange())
	require.NoError(t, err)
	assert.Equal(t, []string{"id ..; max=1000", "id ..; max=1000", ""}, ranges)
}

// retryServer answers with the given statuses in turn, then 200.
func retryServer(t *testing.T, headers http.Header, statuses ...int) (*httptest.Server, *int32) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(atomic.AddInt32(&calls, 1))
		if n <= len(statuses) {
			for k, v := range headers {
				w.Header()[k] = v
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(statuses[n-1])
			fmt.Fprint(w, `{"id":"err","message":"failed"}`)
			return
		}
		fmt.Fprint(w, appJSON("id-1", "app-1"))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// Synthetic: 429 and 502/503/504 are retried within their budgets.
func TestRetryTransportRetries(t *testing.T) {
	tests := []struct {
		name      string
		statuses  []int
		wantCalls int32
		wantCode  int
	}{
		{"429 then 200", []int{429}, 2, 0},
		{"503 then 200", []int{503}, 2, 0},
		{"502, 504 then 200", []int{502, 504}, 3, 0},
		{"three 429s then 200", []int{429, 429, 429}, 4, 0},
		{"gives up after three 429 retries", []int{429, 429, 429, 429}, 4, 429},
		{"gives up after two 5xx retries", []int{503, 503, 503}, 3, 503},
		{"500 is not retried", []int{500}, 1, 500},
		{"403 is not retried", []int{403}, 1, 403},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, calls := retryServer(t, nil, tc.statuses...)
			app, err := NewService(srv.URL, "k", nil).AppInfo(context.Background(), "app-1")
			assert.Equal(t, tc.wantCalls, atomic.LoadInt32(calls))
			if tc.wantCode == 0 {
				require.NoError(t, err)
				assert.Equal(t, "id-1", app.ID)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tc.wantCode, StatusCode(err))
		})
	}
}

// Synthetic: Retry-After sets the wait, capped per wait and in total.
func TestRetryTransportHonoursRetryAfter(t *testing.T) {
	srv, calls := retryServer(t, http.Header{"Retry-After": {"7"}}, 429)
	var waits []time.Duration
	rt := newRetryTransport(http.DefaultTransport)
	rt.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/apps/app-1", nil)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, 200, resp.StatusCode)
	assert.Equal(t, int32(2), atomic.LoadInt32(calls))
	assert.Equal(t, []time.Duration{7 * time.Second}, waits)

	// A Retry-After over the per-wait cap waits the cap, and the fourth 429
	// is returned once the three retries are spent.
	srv2, calls2 := retryServer(t, http.Header{"Retry-After": {"3600"}}, 429, 429, 429, 429)
	waits = nil
	req2, _ := http.NewRequest(http.MethodGet, srv2.URL+"/apps/app-1", nil)
	resp2, err := rt.RoundTrip(req2)
	require.NoError(t, err)
	resp2.Body.Close()
	assert.Equal(t, 429, resp2.StatusCode)
	assert.Equal(t, int32(4), atomic.LoadInt32(calls2))
	assert.Equal(t, []time.Duration{maxRetryWait, maxRetryWait, maxRetryWait}, waits)
}

// Synthetic: the total wait cap stops retrying before the attempt budget.
// Three 429s use up 60s of capped Retry-After waits, so the 503 that follows
// is returned instead of being retried.
func TestRetryTransportTotalCap(t *testing.T) {
	srv, calls := retryServer(t, http.Header{"Retry-After": {"3600"}}, 429, 429, 429, 503)
	var total time.Duration
	rt := newRetryTransport(http.DefaultTransport)
	rt.sleep = func(_ context.Context, d time.Duration) error { total += d; return nil }
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/apps/app-1", nil)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(4), atomic.LoadInt32(calls))
	assert.Equal(t, maxTotalRetryWait, total)
}

// Synthetic: a 503 page from the router (HTML, not JSON) still reaches
// Classify with its status.
func TestRetryTransportNonJSONErrorKeepsStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, "<html>Application Error</html>")
	}))
	defer srv.Close()
	_, err := NewService(srv.URL, "k", nil).AccountInfo(context.Background())
	require.Error(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, StatusCode(err))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(Classify(err)))
}

// Synthetic: Retry-After in seconds and as an HTTP date.
func TestRetryAfter(t *testing.T) {
	h := http.Header{}
	assert.Equal(t, 3*time.Second, retryAfter(h, 3*time.Second))
	h.Set("Retry-After", "5")
	assert.Equal(t, 5*time.Second, retryAfter(h, time.Second))
	h.Set("Retry-After", "999")
	assert.Equal(t, maxRetryWait, retryAfter(h, time.Second))
	h.Set("Retry-After", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat))
	assert.Equal(t, time.Duration(0), retryAfter(h, time.Second))
	h.Set("Retry-After", "soon")
	assert.Equal(t, time.Second, retryAfter(h, time.Second))
	assert.Equal(t, 4*time.Second, backoff(2*time.Second, 2))
	assert.Equal(t, maxRetryWait, backoff(2*time.Second, 10))
}

// Synthetic: error bodies from
// https://devcenter.heroku.com/articles/platform-api-reference#errors
func TestClassifyHTTPStatus(t *testing.T) {
	tests := []struct {
		status int
		id     string
		want   llx.ErrorKind
	}{
		{http.StatusUnauthorized, "unauthorized", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, "forbidden", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusTooManyRequests, "rate_limit", llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{http.StatusServiceUnavailable, "unavailable", llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{http.StatusNotFound, "not_found", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusUnprocessableEntity, "invalid_params", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range tests {
		t.Run(tc.id, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"id":%q,"message":"request failed"}`, tc.id)
			}))
			defer srv.Close()

			_, err := NewService(srv.URL, "k", nil).AccountInfo(context.Background())
			require.Error(t, err)
			assert.Equal(t, tc.status, StatusCode(err))
			classified := Classify(err, ScopeRead)
			assert.Equal(t, tc.want, llx.KindOf(classified))
		})
	}
}

func TestClassifyForbiddenNamesScope(t *testing.T) {
	err := Classify(heroku.Error{StatusCode: http.StatusForbidden}, ScopeReadProtected)
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, []string{ScopeReadProtected}, lerr.Permissions)
}

func TestClassifyUnauthenticatedIsAssetScoped(t *testing.T) {
	err := Classify(heroku.Error{StatusCode: http.StatusUnauthorized})
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, lerr.Scope)
}

// A transport failure got no answer, so it is not a refusal.
func TestClassifyTransportError(t *testing.T) {
	err := Classify(errors.New("dial tcp: connection refused"), ScopeRead)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.Equal(t, 0, StatusCode(err))
	assert.Nil(t, Classify(nil))
}

func TestIsNotFound(t *testing.T) {
	assert.True(t, IsNotFound(heroku.Error{StatusCode: http.StatusNotFound}))
	assert.False(t, IsNotFound(heroku.Error{StatusCode: http.StatusForbidden}))
	assert.False(t, IsNotFound(errors.New("boom")))
}

// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#config-vars-info-for-app
func TestConfigVarNamesKeepsOnlyNames(t *testing.T) {
	const secret = "postgres://user:s3cr3t@db.example.com:5432/app"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/apps/example/config-vars", r.URL.Path)
		fmt.Fprintf(w, `{"FOO":"bar","DATABASE_URL":%q,"EMPTY":null,"BAZ":"qux"}`, secret)
	}))
	defer srv.Close()

	var names ConfigVarNames
	err := NewService(srv.URL, "k", nil).Get(context.Background(), &names, "/apps/example/config-vars", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, ConfigVarNames{"BAZ", "DATABASE_URL", "EMPTY", "FOO"}, names)
	for _, n := range names {
		assert.NotContains(t, n, "s3cr3t")
	}
}

func TestConfigVarNamesEdgeCases(t *testing.T) {
	// Synthetic: an app without config vars answers an empty object.
	var empty ConfigVarNames
	require.NoError(t, empty.UnmarshalJSON([]byte(`{}`)))
	assert.Equal(t, ConfigVarNames{}, empty)

	// Synthetic: a null answer reads as no names.
	var null ConfigVarNames
	require.NoError(t, null.UnmarshalJSON([]byte(`null`)))
	assert.Nil(t, null)

	// Synthetic: nested values are skipped whole, so the next name is still read.
	var nested ConfigVarNames
	require.NoError(t, nested.UnmarshalJSON([]byte(`{"A":{"x":[1,{"y":2}]},"B":[1,2],"C":"z"}`)))
	assert.Equal(t, ConfigVarNames{"A", "B", "C"}, nested)

	// Synthetic: an array is not a config var object.
	var bad ConfigVarNames
	assert.Error(t, bad.UnmarshalJSON([]byte(`["A"]`)))
}

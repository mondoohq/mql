// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The fixtures in testdata are the example 200 responses of Sentry's API
// reference (https://docs.sentry.io/api/), copied on 2026-12-18. Secret
// values in them (a client key's secret and secret DSN, a project's security
// token) were replaced with secretSentinel, so a test can prove they never
// reach a decoded record. The client keys' other DSN URLs were removed; the
// provider does not read them. No live Sentry organization was available.

const secretSentinel = "SENTINEL-SECRET-MUST-NOT-SURFACE"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

type served struct {
	status int
	file   string
	body   string
}

// fixtureServer serves each API path (without /api/0) from a fixture file or
// a literal body.
func fixtureServer(t *testing.T, routes map[string]served) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		route, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(route.status)
		if route.file != "" {
			_, _ = w.Write(fixture(t, route.file))
		} else {
			_, _ = w.Write([]byte(route.body))
		}
	}))
	t.Cleanup(srv.Close)
	return testClient(srv.URL)
}

func testClient(serverURL string) *Client {
	return &Client{baseURL: serverURL, token: "test-token", http: http.DefaultClient}
}

func TestNextCursor(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/pagination/, the first page
	// of a list with more results.
	first := `<https://sentry.io/api/0/organizations/acme/issues/123456/events/?&cursor=0:0:1>; rel="previous"; results="false"; cursor="0:0:1", <https://sentry.io/api/0/organizations/acme/issues/123456/events/?&cursor=0:100:0>; rel="next"; results="true"; cursor="0:100:0"`
	assert.Equal(t, "0:100:0", NextCursor(first))

	// Synthetic: from the same page; the last page marks its next link
	// results="false".
	last := `<https://sentry.io/api/0/x/?&cursor=0:100:1>; rel="previous"; results="true"; cursor="0:100:1", <https://sentry.io/api/0/x/?&cursor=0:200:0>; rel="next"; results="false"; cursor="0:200:0"`
	assert.Equal(t, "", NextCursor(last))

	// Synthetic: a next link without the cursor attribute; the cursor is read
	// from the link's query.
	assert.Equal(t, "0:300:0", NextCursor(`<https://sentry.io/api/0/x/?per_page=100&cursor=0:300:0>; rel="next"; results="true"`))

	// Synthetic: no Link header, as on an endpoint that is not paginated.
	assert.Equal(t, "", NextCursor(""))
}

func TestListFollowsLinkCursor(t *testing.T) {
	// Synthetic: two pages joined by the Link header of
	// https://docs.sentry.io/api/pagination/.
	var cursors []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.URL.Query().Get("cursor")
		cursors = append(cursors, c)
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		switch c {
		case "":
			w.Header().Set("Link", `<http://elsewhere.invalid/api/0/x/?&cursor=0:0:1>; rel="previous"; results="false"; cursor="0:0:1", <http://elsewhere.invalid/api/0/x/?&cursor=0:1:0>; rel="next"; results="true"; cursor="0:1:0"`)
			_, _ = w.Write([]byte(`[{"id":"1"}]`))
		case "0:1:0":
			w.Header().Set("Link", `<http://elsewhere.invalid/api/0/x/?&cursor=0:0:1>; rel="previous"; results="true"; cursor="0:0:1", <http://elsewhere.invalid/api/0/x/?&cursor=0:2:0>; rel="next"; results="false"; cursor="0:2:0"`)
			_, _ = w.Write([]byte(`[{"id":"2"}]`))
		default:
			t.Errorf("unexpected cursor %q", c)
		}
	}))
	defer srv.Close()

	type rec struct {
		ID string `json:"id"`
	}
	got, err := List[rec](context.Background(), testClient(srv.URL), "/x/", "")
	require.NoError(t, err)
	assert.Equal(t, []rec{{"1"}, {"2"}}, got)
	// The next page is requested from the configured server, not the host in
	// the link.
	assert.Equal(t, []string{"", "0:1:0"}, cursors)
}

func TestListStopsOnRepeatedCursor(t *testing.T) {
	// Synthetic: a server that returns the same next cursor forever; no
	// server was seen doing this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<http://x/?&cursor=0:1:0>; rel="next"; results="true"; cursor="0:1:0"`)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	_, err := List[map[string]any](context.Background(), testClient(srv.URL), "/x/", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "twice")
}

func TestListKeepsFixedQuery(t *testing.T) {
	// Synthetic: a path with a fixed parameter, as the teams list sends
	// detailed=0.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/0/organizations/acme/teams/", r.URL.Path)
		assert.Equal(t, "0", r.URL.Query().Get("detailed"))
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	got, err := testClient(srv.URL).Teams(context.Background(), "acme")
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestResponseError(t *testing.T) {
	// Synthetic: status codes and the {"detail": ...} error body of the
	// Sentry API; no live server was available to measure them.
	c := fixtureServer(t, map[string]served{
		"/api/0/organizations/acme/members/":   {status: 403, body: `{"detail":"You do not have permission to perform this action."}`},
		"/api/0/organizations/acme/teams/":     {status: 429, body: `{"detail":"Rate limit exceeded"}`},
		"/api/0/organizations/acme/projects/":  {status: 503, body: ``},
		"/api/0/organizations/acme/repos/":     {status: 404, body: `{"detail":"The requested resource does not exist"}`},
		"/api/0/organizations/acme/workflows/": {status: 200, body: `{"not":"a list"}`},
	})
	ctx := context.Background()

	_, err := c.Members(ctx, "acme")
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Contains(t, err.Error(), "You do not have permission")

	_, err = c.Teams(ctx, "acme")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))

	_, err = c.Projects(ctx, "acme")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))

	_, err = c.Repositories(ctx, "acme")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))

	_, err = c.Alerts(ctx, "acme")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))

	// A wrong token is refused on every call.
	bad := &Client{baseURL: c.baseURL, token: "wrong", http: http.DefaultClient}
	_, err = bad.Members(ctx, "acme")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
}

func TestRetryAfter(t *testing.T) {
	d, ok := retryAfter("30")
	assert.True(t, ok)
	assert.Equal(t, 30*time.Second, d)
	_, ok = retryAfter("Wed, 21 Oct 2015 07:28:00 GMT")
	assert.False(t, ok)
	_, ok = retryAfter("-1")
	assert.False(t, ok)
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var _ net.Error = timeoutErr{}

func TestTransportError(t *testing.T) {
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(transportError(fmt.Errorf("get: %w", timeoutErr{}))))
	// An error that is not a network error stays unclassified.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(transportError(errors.New("unsupported protocol scheme"))))
}

// fastRetries keeps the retry tests quick while exercising the same policy.
var fastRetries = retryPolicy{
	maxRetries:    3,
	waitMin:       time.Millisecond,
	waitMax:       5 * time.Millisecond,
	maxRetryAfter: 2 * time.Second,
}

// sequenceServer answers each request with the next status of statuses and
// repeats the last one; it counts the requests.
func sequenceServer(t *testing.T, retryAfter string, statuses ...int) (*Client, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := statuses[min(calls, len(statuses)-1)]
		calls++
		if status == http.StatusTooManyRequests && retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`[{"id":"1","slug":"a"}]`))
		}
	}))
	t.Cleanup(srv.Close)
	return NewClient(srv.URL, "test-token", fastRetries), &calls
}

func TestRetries(t *testing.T) {
	ctx := context.Background()

	// Synthetic: a rate limit, then the answer.
	c, calls := sequenceServer(t, "", 429, 200)
	teams, err := c.Teams(ctx, "acme")
	require.NoError(t, err)
	assert.Len(t, teams, 1)
	assert.Equal(t, 2, *calls)

	// Synthetic: a gateway error, then the answer.
	c, calls = sequenceServer(t, "", 503, 502, 200)
	_, err = c.Teams(ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, 3, *calls)

	// Synthetic: a 500 is a server bug, not a passing condition: no retry.
	c, calls = sequenceServer(t, "", 500, 200)
	_, err = c.Teams(ctx, "acme")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	assert.Equal(t, 1, *calls)

	// Synthetic: a 403 is never retried.
	c, calls = sequenceServer(t, "", 403, 200)
	_, err = c.Teams(ctx, "acme")
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Equal(t, 1, *calls)
}

func TestRetriesGiveUp(t *testing.T) {
	// Synthetic: a server that stays rate-limited. After the retries the
	// last answer is classified as usual, Retry-After included.
	c, calls := sequenceServer(t, "0", 429)
	_, err := c.Teams(context.Background(), "acme")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	assert.Equal(t, 4, *calls)

	// Synthetic: a Retry-After longer than the policy waits out returns at once.
	c, calls = sequenceServer(t, "3600", 429, 200)
	start := time.Now()
	_, err = c.Teams(context.Background(), "acme")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	assert.Equal(t, 1, *calls)
	assert.Less(t, time.Since(start), time.Second)
}

func TestRetryHonoursRetryAfter(t *testing.T) {
	// Synthetic: Retry-After: 1 is waited out before the second attempt.
	c, calls := sequenceServer(t, "1", 429, 200)
	start := time.Now()
	_, err := c.Teams(context.Background(), "acme")
	require.NoError(t, err)
	assert.Equal(t, 2, *calls)
	assert.GreaterOrEqual(t, time.Since(start), time.Second)
}

func TestCheckRetryRefusedRedirect(t *testing.T) {
	// Synthetic: a refused cross-origin redirect is not retried, a timeout is.
	refused := &url.Error{Op: "Get", URL: "https://sentry.io", Err: errors.New("sentry API redirected from https://sentry.io to https://evil.example")}
	retry, _ := defaultRetryPolicy.checkRetry(context.Background(), nil, refused)
	assert.False(t, retry)
	timeout := &url.Error{Op: "Get", URL: "https://sentry.io", Err: timeoutErr{}}
	retry, _ = defaultRetryPolicy.checkRetry(context.Background(), nil, timeout)
	assert.True(t, retry)
}

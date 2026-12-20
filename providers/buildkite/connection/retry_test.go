// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// retryServer answers with the given statuses in order, then 200 with body.
// It records the request bodies it saw.
func retryServer(t *testing.T, statuses []int, headers map[string]string, body string) (*httptest.Server, *[]string) {
	t.Helper()
	var seen []string
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = append(seen, string(b))
		if calls < len(statuses) {
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(statuses[calls])
			calls++
			_, _ = io.WriteString(w, "busy")
			return
		}
		calls++
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// retryConn returns a connection whose retry transport records its waits
// instead of sleeping.
func retryConn(t *testing.T, srv *httptest.Server) (*BuildkiteConnection, *[]time.Duration) {
	t.Helper()
	var waits []time.Duration
	rt := newRetryTransport(srv.Client().Transport)
	rt.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	c, err := NewTestConnection("acme", srv.URL+"/", srv.URL+"/graphql", &http.Client{Transport: rt})
	require.NoError(t, err)
	return c, &waits
}

// Synthetic: a GraphQL query rate limited once, with Retry-After; no target
// showed this.
func TestRetryGraphQLAfter429HonoursRetryAfter(t *testing.T) {
	srv, seen := retryServer(t, []int{http.StatusTooManyRequests}, map[string]string{"Retry-After": "7"}, `{"data":{"x":1}}`)
	c, waits := retryConn(t, srv)

	var out struct {
		X int `json:"x"`
	}
	require.NoError(t, c.GraphQL(context.Background(), "query { x }", nil, &out))
	assert.Equal(t, 1, out.X)
	assert.Equal(t, []time.Duration{7 * time.Second}, *waits)
	// The POST body is replayed on the retry.
	require.Len(t, *seen, 2)
	assert.Equal(t, (*seen)[0], (*seen)[1])
	assert.Contains(t, (*seen)[1], "query { x }")
}

// Synthetic: a REST read rate limited once with only RateLimit-Reset, the
// header the REST API documents; no target showed this.
func TestRetryRESTAfter429UsesRateLimitReset(t *testing.T) {
	srv, _ := retryServer(t, []int{http.StatusTooManyRequests}, map[string]string{"RateLimit-Reset": "3"}, `{"id":"a"}`)
	c, waits := retryConn(t, srv)

	var out item
	require.NoError(t, c.Get(context.Background(), c.OrgPath(), &out))
	assert.Equal(t, "a", out.ID)
	assert.Equal(t, []time.Duration{3 * time.Second}, *waits)
}

// Synthetic: a gateway that fails twice and then answers; no target showed
// this.
func TestRetry503ThenSucceeds(t *testing.T) {
	srv, seen := retryServer(t, []int{http.StatusServiceUnavailable, http.StatusBadGateway}, nil, `{"data":{"x":2}}`)
	c, waits := retryConn(t, srv)

	var out struct {
		X int `json:"x"`
	}
	require.NoError(t, c.GraphQL(context.Background(), "query { x }", nil, &out))
	assert.Equal(t, 2, out.X)
	assert.Len(t, *seen, 3)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *waits)
}

// Synthetic: a gateway that never recovers; no target showed this.
func TestRetry503GivesUpAfterTwoRetries(t *testing.T) {
	srv, seen := retryServer(t, []int{503, 503, 503, 503}, nil, `{"data":{}}`)
	c, _ := retryConn(t, srv)

	err := c.GraphQL(context.Background(), "query { x }", nil, &struct{}{})
	require.Error(t, err)
	assert.Len(t, *seen, 3)
	assert.True(t, errors.Is(Classify(err, ""), llx.ErrTargetUnavailable))
}

// Synthetic: an API that keeps rate limiting past the one minute budget; no
// target showed this.
func TestRetry429GivesUpAfterBudget(t *testing.T) {
	srv, seen := retryServer(t, []int{429, 429, 429, 429, 429}, map[string]string{"Retry-After": "25"}, `{"id":"a"}`)
	c, waits := retryConn(t, srv)

	err := c.Get(context.Background(), c.OrgPath(), &item{})
	require.Error(t, err)
	var rl *RateLimitError
	require.True(t, errors.As(err, &rl))
	assert.Equal(t, 25*time.Second, rl.RetryAfter)
	// 25s + 25s fit in the minute, a third wait would not.
	assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, *waits)
	assert.Len(t, *seen, 3)
	assert.True(t, errors.Is(Classify(err, ""), llx.ErrTooManyRequests))
}

// Synthetic: header shapes; no target showed this.
func TestRateLimitWait(t *testing.T) {
	h := http.Header{}
	assert.Equal(t, defaultRateLimitWait, rateLimitWait(h))
	h.Set("RateLimit-Reset", "12")
	assert.Equal(t, 12*time.Second, rateLimitWait(h))
	h.Set("Retry-After", "4")
	assert.Equal(t, 4*time.Second, rateLimitWait(h))
	h.Set("Retry-After", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat))
	assert.Equal(t, time.Second, rateLimitWait(h))
}

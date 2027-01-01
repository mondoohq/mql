// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testConn(srv *httptest.Server) *FlyioConnection {
	return &FlyioConnection{
		token:      "test-token",
		org:        "acme",
		restURL:    srv.URL,
		graphqlURL: srv.URL + "/graphql",
		client:     srv.Client(),
	}
}

type item struct {
	ID string `json:"id"`
}

// Synthetic: from https://docs.fly.io/api/machines/openapi.json, GET
// /v1/apps/{app_name}/machines: a bare array, with the next cursor in the
// fly-next-cursor header. A page may be empty while more remain.
func TestGetHeaderPagedFollowsHeaderCursor(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "1000", r.URL.Query().Get("limit"))
		switch r.URL.Query().Get("cursor") {
		case "":
			w.Header().Set("fly-next-cursor", "c2")
			_, _ = io.WriteString(w, `[{"id":"a"},{"id":"b"}]`)
		case "c2":
			// an empty page that still hands out a cursor
			w.Header().Set("fly-next-cursor", "c3")
			_, _ = io.WriteString(w, `[]`)
		case "c3":
			_, _ = io.WriteString(w, `[{"id":"c"}]`)
		default:
			t.Errorf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	q := url.Values{}
	q.Set("limit", "1000")
	got, err := GetHeaderPaged[item](context.Background(), testConn(srv), "/v1/apps/x/machines", q)
	require.NoError(t, err)
	assert.Equal(t, 3, calls)
	assert.Equal(t, []item{{"a"}, {"b"}, {"c"}}, got)
}

// Synthetic: an endpoint that echoes the cursor it was sent must not loop.
func TestGetHeaderPagedStopsOnRepeatedCursor(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("fly-next-cursor", "same")
		_, _ = io.WriteString(w, `[{"id":"a"}]`)
	}))
	defer srv.Close()

	got, err := GetHeaderPaged[item](context.Background(), testConn(srv), "/v1/apps/x/volumes", nil)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
	assert.Len(t, got, 2)
}

// Synthetic: from https://docs.fly.io/api/machines/openapi.json, GET /v1/apps
// (ListAppsResponse): items under "apps", next cursor in the body's
// next_cursor, absent on the last page.
func TestGetBodyPagedFollowsBodyCursor(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Equal(t, "acme", r.URL.Query().Get("org_slug"))
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = io.WriteString(w, `{"apps":[{"id":"a"}],"next_cursor":"n2","total_apps":2}`)
		case "n2":
			_, _ = io.WriteString(w, `{"apps":[{"id":"b"}],"total_apps":2}`)
		default:
			t.Errorf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	q := url.Values{}
	q.Set("org_slug", "acme")
	got, err := GetBodyPaged[item](context.Background(), testConn(srv), "/v1/apps", q, "apps")
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
	assert.Equal(t, []item{{"a"}, {"b"}}, got)
}

// Synthetic: from the Relay connection shape in fly-go's schema.graphql
// (PageInfo { hasNextPage endCursor }).
func TestGraphQLPagedFollowsPageInfo(t *testing.T) {
	var afters []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/graphql", r.URL.Path)
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		assert.Equal(t, "acme", req.Variables["slug"])
		afters = append(afters, req.Variables["after"])
		if req.Variables["after"] == nil {
			_, _ = io.WriteString(w, `{"data":{"items":{"nodes":[{"id":"a"}],"pageInfo":{"hasNextPage":true,"endCursor":"e1"}}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"items":{"nodes":[{"id":"b"}],"pageInfo":{"hasNextPage":false,"endCursor":"e2"}}}}`)
	}))
	defer srv.Close()

	type data struct {
		Items struct {
			Nodes    []item   `json:"nodes"`
			PageInfo PageInfo `json:"pageInfo"`
		} `json:"items"`
	}
	got, err := GraphQLPaged(context.Background(), testConn(srv), "query", map[string]any{"slug": "acme"},
		func(d *data) ([]item, *PageInfo, error) { return d.Items.Nodes, &d.Items.PageInfo, nil })
	require.NoError(t, err)
	assert.Equal(t, []item{{"a"}, {"b"}}, got)
	assert.Equal(t, []any{nil, "e1"}, afters)
}

// Synthetic: a GraphQL response with an errors array and partial data fails,
// so a partial member or token list never reads as a complete one.
func TestGraphQLErrorsFailEvenWithPartialData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"organization":{"id":"o"}},"errors":[{"message":"Not authorized"}]}`)
	}))
	defer srv.Close()

	var out map[string]any
	err := testConn(srv).GraphQL(context.Background(), "query", nil, &out)
	var gqlErr *GraphQLError
	require.ErrorAs(t, err, &gqlErr)
	assert.Equal(t, []string{"Not authorized"}, gqlErr.Messages)
	assert.Nil(t, out)
}

// Measured: POST https://api.fly.io/graphql with an invalid bearer token,
// organization(slug:) query, 2026-12-18. HTTP 200, code UNAUTHORIZED, and the
// kind is Unauthenticated, not Forbidden.
func TestGraphQLInvalidTokenIsUnauthenticated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"errors":[{"message":"You must be authenticated to view this.","locations":[{"line":1,"column":22}],"path":["organization"],"extensions":{"code":"UNAUTHORIZED"}}],"data":{"organization":null}}`)
	}))
	defer srv.Close()

	var out map[string]any
	err := testConn(srv).GraphQL(context.Background(), "query", nil, &out)
	var gqlErr *GraphQLError
	require.ErrorAs(t, err, &gqlErr)
	classified := Classify(err)
	assert.True(t, errors.Is(classified, llx.ErrUnauthenticated))
	assert.False(t, errors.Is(classified, llx.ErrForbidden))
}

// Synthetic: a nested connection whose first page came with its parent starts
// the walk at the cursor it was given.
func TestGraphQLPagedStartsAtGivenCursor(t *testing.T) {
	var afters []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		afters = append(afters, req.Variables["after"])
		_, _ = io.WriteString(w, `{"data":{"items":{"nodes":[{"id":"c"}],"pageInfo":{"hasNextPage":false,"endCursor":"e3"}}}}`)
	}))
	defer srv.Close()

	type data struct {
		Items struct {
			Nodes    []item   `json:"nodes"`
			PageInfo PageInfo `json:"pageInfo"`
		} `json:"items"`
	}
	got, err := GraphQLPaged(context.Background(), testConn(srv), "query", map[string]any{"after": "e2"},
		func(d *data) ([]item, *PageInfo, error) { return d.Items.Nodes, &d.Items.PageInfo, nil })
	require.NoError(t, err)
	assert.Equal(t, []item{{"c"}}, got)
	assert.Equal(t, []any{"e2"}, afters)
}

// Synthetic: from the ErrorResponse schema in
// https://docs.fly.io/api/machines/openapi.json ({"error": "..."}).
func TestNon2xxBecomesAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate limited"}`)
	}))
	defer srv.Close()

	var out any
	err := testConn(srv).Get(context.Background(), "/v1/apps", nil, &out)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusTooManyRequests, apiErr.StatusCode)
	assert.Equal(t, "rate limited", apiErr.Message)
	assert.Equal(t, 7*time.Second, apiErr.RetryAfter)

	classified := Classify(err)
	assert.True(t, errors.Is(classified, llx.ErrTooManyRequests))
}

// Synthetic: status codes and errors chosen to cover each branch; no target
// showed these.
func TestClassify(t *testing.T) {
	cases := []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, llx.ErrUnauthenticated},
		{http.StatusForbidden, llx.ErrForbidden},
		{http.StatusServiceUnavailable, llx.ErrTargetUnavailable},
	}
	for _, c := range cases {
		err := Classify(&APIError{StatusCode: c.status, Path: "/v1/apps"})
		assert.True(t, errors.Is(err, c.want), "status %d", c.status)
	}

	// A 404 and a transport error stay unclassified.
	notFound := &APIError{StatusCode: http.StatusNotFound, Path: "/v1/apps/x"}
	assert.Same(t, error(notFound), Classify(notFound))
	transport := errors.New("dial tcp: connection refused")
	assert.Same(t, transport, Classify(transport))
	assert.False(t, errors.Is(Classify(transport), llx.ErrForbidden))

	// A GraphQL "Not authorized" answer is a refusal; any other GraphQL error
	// stays unclassified.
	denied := &GraphQLError{Messages: []string{"Not authorized to access this organization"}}
	assert.True(t, errors.Is(Classify(denied), llx.ErrForbidden))
	other := &GraphQLError{Messages: []string{"Could not find App"}}
	assert.Same(t, error(other), Classify(other))
}

// Synthetic: from fly-go auth.go AuthorizationHeader, which sends macaroon
// tokens with the FlyV1 scheme and every other token as a bearer token.
func TestAuthorizationHeader(t *testing.T) {
	assert.Equal(t, "Bearer abc123", AuthorizationHeader("abc123"))
	assert.Equal(t, "FlyV1 fm2_abc", AuthorizationHeader("fm2_abc"))
	assert.Equal(t, "FlyV1 fm1r_abc,fm2_def", AuthorizationHeader("fm1r_abc,fm2_def"))
	assert.Equal(t, "FlyV1 fm2_abc", AuthorizationHeader("FlyV1 fm2_abc"))
	assert.Equal(t, "Bearer abc", AuthorizationHeader("  Bearer abc "))
}

// Synthetic: a body past maxResponseBytes is refused rather than read whole.
func TestOversizedResponseIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 1<<20)
		for i := 0; i <= maxResponseBytes>>20; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	var out any
	err := testConn(srv).Get(context.Background(), "/v1/apps", nil, &out)
	assert.ErrorContains(t, err, "response exceeds")
}

// Synthetic: a 500 or a 502 gives the user nothing to act on.
func TestClassifyServerErrors(t *testing.T) {
	for _, code := range []int{500, 502} {
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(&APIError{StatusCode: code})), code)
	}
}

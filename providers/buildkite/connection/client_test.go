// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/buildkite/go-buildkite/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

type item struct {
	ID string `json:"id"`
}

func newTestConn(t *testing.T, srv *httptest.Server) *BuildkiteConnection {
	t.Helper()
	c, err := NewTestConnection("acme", srv.URL+"/", srv.URL+"/graphql", srv.Client())
	require.NoError(t, err)
	return c
}

// Synthetic: Link header pagination as described at
// https://buildkite.com/docs/apis/rest-api#pagination; no target showed this.
func TestGetPagedFollowsLinkHeader(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "/v2/organizations/acme/pipelines", r.URL.Path)
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 3 {
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=%d&per_page=100>; rel="next"`, "http://"+r.Host, r.URL.Path, page+1))
		}
		fmt.Fprintf(w, `[{"id":"p%d-a"},{"id":"p%d-b"}]`, page, page)
	}))
	defer srv.Close()

	c := newTestConn(t, srv)
	got, err := GetPaged[item](context.Background(), c, c.OrgPath("pipelines"))
	require.NoError(t, err)
	assert.Equal(t, 3, calls)
	require.Len(t, got, 6)
	assert.Equal(t, "p1-a", got[0].ID)
	assert.Equal(t, "p3-b", got[5].ID)
}

// Synthetic: a server whose next link points back at the current page; no
// target showed this.
func TestGetPagedStopsOnStuckNextPage(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Link", fmt.Sprintf(`<http://%s%s?page=1>; rel="next"`, r.Host, r.URL.Path))
		_, _ = io.WriteString(w, `[{"id":"a"}]`)
	}))
	defer srv.Close()

	c := newTestConn(t, srv)
	got, err := GetPaged[item](context.Background(), c, c.OrgPath("agents"))
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.Len(t, got, 1)
}

func TestOrgPathEscapesSegments(t *testing.T) {
	c := &BuildkiteConnection{org: "acme"}
	assert.Equal(t, "v2/organizations/acme/pipelines/a%2Fb/schedules", c.OrgPath("pipelines", "a/b", "schedules"))
	assert.Equal(t, "v2/analytics/organizations/acme/suites", c.AnalyticsOrgPath("suites"))
}

// Synthetic: REST error bodies as described at
// https://buildkite.com/docs/apis/rest-api#errors; no target showed this.
func TestClassifyRESTErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusBadGateway, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusServiceUnavailable, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"message":"nope"}`)
			}))
			defer srv.Close()
			c := newTestConn(t, srv)
			var out map[string]any
			err := Classify(c.Get(context.Background(), c.OrgPath(), &out), "read_organizations")
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
		})
	}
}

func TestClassifyLeavesOtherErrorsUnclassified(t *testing.T) {
	transport := errors.New("dial tcp: connection refused")
	assert.Equal(t, transport, Classify(transport, "read_agents"))
	assert.Nil(t, Classify(nil, "read_agents"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"No organization found"}`)
	}))
	defer srv.Close()
	c := newTestConn(t, srv)
	var out map[string]any
	err := c.Get(context.Background(), c.OrgPath(), &out)
	require.Error(t, err)
	assert.True(t, IsNotFound(err))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(err, "")))
}

// Synthetic: GraphQL envelope as described at
// https://buildkite.com/docs/apis/graphql-api; no target showed this.
func TestGraphQLDecodesData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/graphql", r.URL.Path)
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		assert.Contains(t, string(body), `"slug":"acme"`)
		_, _ = io.WriteString(w, `{"data":{"organization":{"membersRequireTwoFactorAuthentication":true}}}`)
	}))
	defer srv.Close()

	c := newTestConn(t, srv)
	var out struct {
		Organization struct {
			Enforced bool `json:"membersRequireTwoFactorAuthentication"`
		} `json:"organization"`
	}
	require.NoError(t, c.GraphQL(context.Background(), "query", map[string]any{"slug": "acme"}, &out))
	assert.True(t, out.Organization.Enforced)
}

// Synthetic: a GraphQL answer with partial data and an errors array; no target
// showed this.
func TestGraphQLErrorsFailTheCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"organization":null},"errors":[{"message":"Your access token does not have the graphql scope"}]}`)
	}))
	defer srv.Close()

	c := newTestConn(t, srv)
	var out map[string]any
	err := c.GraphQL(context.Background(), "query", nil, &out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "graphql scope")
	var gqlErr GraphQLErrors
	assert.True(t, errors.As(err, &gqlErr))
}

func TestGraphQLHTTPStatusIsClassified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"Forbidden"}`)
	}))
	defer srv.Close()

	c := newTestConn(t, srv)
	var out map[string]any
	err := Classify(c.GraphQL(context.Background(), "query", nil, &out), "graphql")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

func TestGraphQLMalformedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<html>not json</html>`)
	}))
	defer srv.Close()

	c := newTestConn(t, srv)
	var out map[string]any
	err := c.GraphQL(context.Background(), "query", nil, &out)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: Buildkite answers a GraphQL refusal with HTTP 200 and an errors
// array; the type, or failing that the message, decides the kind. No target
// showed these exact bodies.
func TestGraphQLRefusalsAreClassified(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		kind llx.ErrorKind
	}{
		{"forbidden type", `{"data":null,"errors":[{"message":"nope","type":"FORBIDDEN"}]}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"not found type", `{"data":{"organization":null},"errors":[{"message":"No organization found","type":"NOT_FOUND"}]}`, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{"not authorized message", `{"data":null,"errors":[{"message":"You are not authorized to view this organization"}]}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"missing graphql scope", `{"data":null,"errors":[{"message":"Your access token does not have the graphql scope"}]}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"syntax error", `{"data":null,"errors":[{"message":"Parse error on \"}\" (RCURLY)"}]}`, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"mixed", `{"data":null,"errors":[{"message":"x","type":"FORBIDDEN"},{"message":"Field 'y' doesn't exist"}]}`, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := newTestConn(t, srv)
			var out map[string]any
			err := Classify(c.GraphQL(context.Background(), "query", nil, &out), "graphql")
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
		})
	}
}

// Synthetic: a 429 carries the Retry-After the API sent, from REST and from
// GraphQL; no target showed this.
func TestTooManyRequestsCarriesRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "17")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"message":"slow down"}`)
	}))
	defer srv.Close()
	c := newTestConn(t, srv)

	var out map[string]any
	// The REST client retries a 429 on GET itself, so the REST case is the
	// error it returns once it gives up.
	restResp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"17"}}}
	for name, err := range map[string]error{
		"rest":    Classify(&buildkite.ErrorResponse{Response: restResp, Message: "slow down"}, "read_organizations"),
		"graphql": Classify(c.GraphQL(context.Background(), "query", nil, &out), "graphql"),
	} {
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err), name)
		var e *llx.Error
		require.True(t, errors.As(err, &e), name)
		assert.Equal(t, 17*time.Second, e.RetryAfter, name)
	}
}

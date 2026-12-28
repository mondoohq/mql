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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testConnection(t *testing.T, handler http.HandlerFunc) *CloudfoundryConnection {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return &CloudfoundryConnection{apiRoot: srv.URL, host: "test", client: srv.Client(), staticToken: "tok"}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		body       string
		retryAfter string
		kind       error
		assetScope bool
		notOffered bool
		notFound   bool
	}{
		{
			// Measured: Korifi 0.18.0, a token it does not know; and Cloud
			// Foundry (API 3.240.0) for the token of a UAA client without
			// the authority cloud_controller.read.
			name: "unknown token", status: 401,
			body: `{"errors":[{"detail":"Invalid Auth Token","title":"CF-InvalidAuthToken","code":1000}]}`,
			kind: llx.ErrUnauthenticated, assetScope: true,
		},
		{
			// Measured: Korifi 0.18.0, a space auditor reading an app's variables.
			name: "role too small", status: 403,
			body: `{"errors":[{"detail":"You are not authorized to perform the requested action","title":"CF-NotAuthorized","code":10003}]}`,
			kind: llx.ErrForbidden,
		},
		{
			// Measured: Korifi 0.18.0, /v3/feature_flags, which it does not have.
			name: "unknown path", status: 404,
			body: `{"errors":[{"detail":"Unknown request","title":"CF-NotFound","code":10000}]}`,
			kind: llx.ErrNotApplicable, notOffered: true,
		},
		{
			// Measured: Korifi 0.18.0, /v3/security_groups in its default setup.
			name: "feature off", status: 400,
			body: `{"errors":[{"detail":"Experimental security groups support is not enabled","title":"CF-InvalidRequest","code":10004}]}`,
			kind: llx.ErrNotApplicable, notOffered: true,
		},
		{
			// Measured: Korifi 0.18.0, the current droplet of an app that was never started.
			name: "missing object", status: 404,
			body:     `{"errors":[{"detail":"Droplet not found","title":"CF-ResourceNotFound","code":10010}]}`,
			notFound: true,
		},
		{
			// Synthetic: a bad request of another kind stays unclassified.
			name: "bad request", status: 400,
			body: `{"errors":[{"detail":"The query parameter is invalid","title":"CF-BadQueryParameter","code":10005}]}`,
		},
		{
			// Synthetic: the rate limit as the Cloud Controller documents it.
			name: "rate limit", status: 429, retryAfter: "30",
			body: `{"errors":[{"detail":"Rate Limit Exceeded","title":"CF-RateLimitExceeded","code":10013}]}`,
			kind: llx.ErrTooManyRequests,
		},
		{
			// Synthetic: a gateway in front of the API that answers with HTML.
			name: "gateway error", status: 503, body: `<html>bad gateway</html>`,
			kind: llx.ErrTargetUnavailable,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
				if c.retryAfter != "" {
					w.Header().Set("Retry-After", c.retryAfter)
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			})
			err := conn.Get(context.Background(), "/v3/apps", nil, nil)
			require.Error(t, err)
			assert.Equal(t, c.notOffered, IsNotOffered(err))
			assert.Equal(t, c.notFound, IsResourceNotFound(err))

			classified := Classify(err)
			if c.kind == nil {
				assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(classified))
				return
			}
			assert.ErrorIs(t, classified, c.kind)
			var lerr *llx.Error
			require.True(t, errors.As(classified, &lerr))
			assert.Equal(t, c.assetScope, lerr.Scope == llx.ErrorScope_ERROR_SCOPE_ASSET)
			if c.retryAfter != "" {
				assert.Equal(t, 30*time.Second, lerr.RetryAfter)
			}
		})
	}
}

func TestClassifyLeavesTransportErrors(t *testing.T) {
	// Synthetic: a server that is gone is not a refusal of the API.
	conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {})
	conn.apiRoot = "https://127.0.0.1:1"
	err := conn.Get(context.Background(), "/v3/apps", nil, nil)
	require.Error(t, err)
	assert.False(t, IsUnauthenticated(err))
	assert.False(t, IsForbidden(err))
	assert.False(t, IsNotOffered(err))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(err)))
}

type item struct {
	GUID string `json:"guid"`
}

// pagedHandler serves total records in pages. Its next link names another
// host, as Korifi's does (https://localhost:443/...), so a client that
// followed the link would not come back.
func pagedHandler(t *testing.T, total int, pages *[]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "bearer tok", r.Header.Get("Authorization"))
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		*pages = append(*pages, r.URL.Query().Get("page"))
		start := (page - 1) * perPage
		body := `{"pagination":{"next":`
		if start+perPage < total {
			body += fmt.Sprintf(`{"href":"https://elsewhere.invalid/v3/items?page=%d&per_page=%d"}`, page+1, perPage)
		} else {
			body += "null"
		}
		body += `},"resources":[`
		for i := start; i < start+perPage && i < total; i++ {
			if i > start {
				body += ","
			}
			body += fmt.Sprintf(`{"guid":"g%d"}`, i)
		}
		_, _ = w.Write([]byte(body + "]}"))
	}
}

func TestGetPaged(t *testing.T) {
	// Measured: the shape of the pagination block, with per_page=1 against
	// Korifi 0.18.0: "next" is an object with "href", and null on the last page.
	var pages []string
	conn := testConnection(t, pagedHandler(t, 5, &pages))
	got, err := getPaged[item](context.Background(), conn, "/v3/items", nil, 2)
	require.NoError(t, err)
	require.Len(t, got, 5)
	assert.Equal(t, "g0", got[0].GUID)
	assert.Equal(t, "g4", got[4].GUID)
	assert.Equal(t, []string{"1", "2", "3"}, pages)

	// Measured: a list with nothing in it, as /v3/users on Korifi.
	pages = nil
	conn = testConnection(t, pagedHandler(t, 0, &pages))
	got, err = getPaged[item](context.Background(), conn, "/v3/items", nil, 2)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, []string{"1"}, pages)
}

func TestGetPagedEndsOnAServerThatNeverDoes(t *testing.T) {
	// Synthetic: a server that always names a next page but sends no records.
	calls := 0
	conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"pagination":{"next":{"href":"https://x.invalid/next"}},"resources":[]}`))
	})
	got, err := getPaged[item](context.Background(), conn, "/v3/items", nil, 2)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 1, calls)
}

// Synthetic: a server that plays the login of a UAA client. The shape of the
// token answer (access_token, token_type, expires_in) and the login link of
// the root document are as Cloud Foundry (API 3.240.0) with UAA sent them on
// 2026-12-24; the tokens and the life time here are made up.
func TestClientCredentialsLogin(t *testing.T) {
	tokens := 0
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			assert.Empty(t, r.Header.Get("Authorization"))
			_, _ = w.Write([]byte(`{"links":{"login":{"href":"` + srv.URL + `/"},"uaa":{"href":"https://uaa.invalid"}}}`))
		case "/oauth/token":
			user, pass, ok := r.BasicAuth()
			assert.True(t, ok)
			assert.Equal(t, "scanner", user)
			assert.Equal(t, "s%3Acret", pass)
			require.NoError(t, r.ParseForm())
			assert.Equal(t, "client_credentials", r.PostForm.Get("grant_type"))
			tokens++
			_, _ = w.Write([]byte(fmt.Sprintf(`{"access_token":"t%d","token_type":"bearer","expires_in":600}`, tokens)))
		case "/v3/apps":
			_, _ = w.Write([]byte(`{"seen":"` + r.Header.Get("Authorization") + `"}`))
		}
	}))
	t.Cleanup(srv.Close)
	conn := &CloudfoundryConnection{apiRoot: srv.URL, host: "test", client: srv.Client(), clientID: "scanner", clientSecret: "s:cret"}

	var res struct {
		Seen string `json:"seen"`
	}
	require.NoError(t, conn.Get(context.Background(), "/v3/apps", nil, &res))
	assert.Equal(t, "bearer t1", res.Seen)
	// The token is kept while it is valid.
	require.NoError(t, conn.Get(context.Background(), "/v3/apps", nil, &res))
	assert.Equal(t, "bearer t1", res.Seen)
	assert.Equal(t, 1, tokens)
	// And replaced once it is about to end.
	conn.tokenExpires = time.Now().Add(-time.Second)
	require.NoError(t, conn.Get(context.Background(), "/v3/apps", nil, &res))
	assert.Equal(t, "bearer t2", res.Seen)
}

func TestClientCredentialsRefused(t *testing.T) {
	// Measured: UAA's answer to a wrong client secret, status 401, 2026-12-24.
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`{"links":{"login":{"href":"` + srv.URL + `"}}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"Bad credentials"}`))
	}))
	t.Cleanup(srv.Close)
	conn := &CloudfoundryConnection{apiRoot: srv.URL, host: "test", client: srv.Client(), clientID: "scanner", clientSecret: "wrong"}
	err := conn.Get(context.Background(), "/v3/apps", nil, nil)
	require.Error(t, err)
	assert.True(t, IsUnauthenticated(err))
	assert.ErrorContains(t, err, "Bad credentials")
}

func TestLoginServerMustBeHTTPS(t *testing.T) {
	// Measured: Korifi 0.18.0 names itself as login server and has no
	// /oauth/token. Synthetic here: a root document without an https link.
	conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"links":{"login":null,"uaa":{"href":"http://uaa.example.com"}}}`))
	})
	conn.staticToken, conn.clientID, conn.clientSecret = "", "a", "b"
	err := conn.Get(context.Background(), "/v3/apps", nil, nil)
	assert.ErrorContains(t, err, "names no https login server")
}

// Synthetic: a 500 or a 502 gives the user nothing to act on.
func TestClassifyServerErrors(t *testing.T) {
	for _, code := range []int{500, 502} {
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(&APIError{StatusCode: code})), code)
	}
}

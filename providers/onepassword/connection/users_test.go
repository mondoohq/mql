// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const testAccount = "WX52YXL2MVEPBK43P3R4XMWKXI"

// Synthetic: from the listUsers example of
// https://www.1password.dev/static/files/users-api/1password-users-api_v1_2026-10-05.yaml
const usersPage1 = `{"results":[{"id":"IR7VJHJ36JHINBFAD7V2T5MP3E","email":"wendy_appleseed@agilebits.com","display_name":"Wendy Appleseed","state":"ACTIVE","create_time":"2024-01-15T10:30:00Z","path":"accounts/WX52YXL2MVEPBK43P3R4XMWKXI/users/IR7VJHJ36JHINBFAD7V2T5MP3E"},{"id":"56YE2TYN2VFYRLNSHKPW5NVT5E","email":"riley_smith@example.com","display_name":"Riley Smith","state":"SUSPENDED","create_time":"2024-03-20T09:15:00Z","path":"accounts/WX52YXL2MVEPBK43P3R4XMWKXI/users/56YE2TYN2VFYRLNSHKPW5NVT5E"}],"next_page_token":"CAIQAg"}`

// Synthetic: a last page, which the same spec says omits next_page_token.
const usersPage2 = `{"results":[{"id":"4HCGRGYCTRQFBMGVEGTABYDU2V","email":"wendy@example.com","display_name":"Wendy Appleseed","state":"ACTIVE","create_time":"2025-02-01T08:00:00Z"}]}`

// oauthMux serves the OAuth token endpoint the Users and Events APIs share and
// checks every other request carries the issued token.
// Synthetic: token response from https://www.1password.dev/events-api/v3/get-started
func oauthMux(t *testing.T, api http.HandlerFunc) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/oauth/token" {
			id, secret, ok := r.BasicAuth()
			if !ok || id != "client" || secret != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
				return
			}
			assert.Equal(t, "client_credentials", r.FormValue("grant_type"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":900,"scope":"users.view audit-events.view"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"unauthenticated","message":"missing token"}`))
			return
		}
		assert.Equal(t, userAgent, r.Header.Get("User-Agent"))
		api(w, r)
	}))
}

func oauthOpts(srv *httptest.Server) Options {
	return Options{ClientID: "client", ClientSecret: "secret", AccountID: testAccount, APIURL: srv.URL}
}

// Synthetic: the usersPage fixtures served in two pages.
func TestListAPIUsersPaginates(t *testing.T) {
	var queries []string
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/accounts/"+testAccount+"/users", r.URL.Path)
		queries = append(queries, r.URL.RawQuery)
		if r.URL.Query().Get("page_token") == "CAIQAg" {
			_, _ = w.Write([]byte(usersPage2))
			return
		}
		_, _ = w.Write([]byte(usersPage1))
	})
	defer srv.Close()

	conn := testConn(t, srv, oauthOpts(srv))
	users, err := conn.ListUsers(context.Background())
	require.NoError(t, err)
	require.Len(t, users, 3)
	assert.Equal(t, []string{"max_page_size=1000", "page_token=CAIQAg"}, queries)

	assert.Equal(t, "IR7VJHJ36JHINBFAD7V2T5MP3E", users[0].ID)
	assert.Equal(t, "wendy_appleseed@agilebits.com", users[0].Email)
	assert.Equal(t, "Wendy Appleseed", users[0].DisplayName)
	assert.Equal(t, "ACTIVE", users[0].State)
	assert.Equal(t, "users-api", users[0].Source)
	require.NotNil(t, users[0].CreatedAt)
	assert.Equal(t, 2024, users[0].CreatedAt.Year())
	assert.Equal(t, "SUSPENDED", users[1].State)

	// Cached for the scan.
	_, err = conn.ListUsers(context.Background())
	require.NoError(t, err)
	assert.Len(t, queries, 2)
}

// Synthetic: a server that keeps returning the same page token.
func TestListAPIUsersStuckCursor(t *testing.T) {
	calls := 0
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"results":[{"id":"A"}],"next_page_token":"same"}`))
	})
	defer srv.Close()
	conn := testConn(t, srv, oauthOpts(srv))
	users, err := conn.ListUsers(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "repeated a page token after 2 results")
	assert.Nil(t, users, "a cut-short list is not returned")
	assert.Equal(t, 2, calls)
}

// Synthetic: a server that hands out a new page token forever; no target
// showed this.
func TestListAPIUsersTooManyPages(t *testing.T) {
	defer func(n int) { maxPages = n }(maxPages)
	maxPages = 4
	calls := 0
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = fmt.Fprintf(w, `{"results":[{"id":"U%d"}],"next_page_token":"T%d"}`, calls, calls)
	})
	defer srv.Close()
	conn := testConn(t, srv, oauthOpts(srv))
	_, err := conn.ListUsers(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not end after 4 pages (4 results)")
	assert.Equal(t, 4, calls)
}

// Synthetic: a Users API that answers 403.
func TestListUsersForbiddenNamesScope(t *testing.T) {
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"permission_denied","message":"insufficient scope"}`))
	})
	defer srv.Close()
	conn := testConn(t, srv, oauthOpts(srv))
	_, err := conn.ListUsers(context.Background())
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, lerr.Kind)
	assert.Equal(t, []string{"users.view"}, lerr.Permissions)
}

// Synthetic: an OAuth application without an account ID.
func TestListUsersNeedsAccountID(t *testing.T) {
	srv := oauthMux(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL.Path)
	})
	defer srv.Close()
	o := oauthOpts(srv)
	o.AccountID = ""
	conn := testConn(t, srv, o)
	_, err := conn.ListUsers(context.Background())
	var nc *ErrNotConfigured
	require.True(t, errors.As(err, &nc))
	assert.Contains(t, nc.Flags, "--account")
}

// Synthetic: users from the Users API and from provisioning, looked up in
// another letter case and by keys they do not have.
func TestUserIndex(t *testing.T) {
	ix := NewUserIndex([]User{
		{ID: "IR7VJHJ36JHINBFAD7V2T5MP3E", Email: "Wendy@Example.com"},
		{ID: "56YE2TYN2VFYRLNSHKPW5NVT5E", Email: "riley@example.com"},
		{ScimID: "u3", Email: "sam@example.com"},
	})
	assert.Equal(t, "riley@example.com", ix.ByID("56YE2TYN2VFYRLNSHKPW5NVT5E").Email)
	assert.Equal(t, "riley@example.com", ix.ByID("56ye2tyn2vfyrlnshkpw5nvt5e").Email)
	assert.Nil(t, ix.ByID(""), "users without a UUID are not indexed under the empty ID")
	assert.Nil(t, ix.ByID("nobody"))
	assert.Equal(t, "IR7VJHJ36JHINBFAD7V2T5MP3E", ix.ByEmail("wendy@example.com").ID)
	assert.Nil(t, ix.ByEmail(""))
	assert.Equal(t, "sam@example.com", ix.ByScimID("u3").Email)
	assert.Nil(t, ix.ByScimID(""))

	assert.Equal(t, "IR7VJHJ36JHINBFAD7V2T5MP3E", User{ID: "IR7VJHJ36JHINBFAD7V2T5MP3E", ScimID: "u1"}.Key())
	assert.Equal(t, "scim:u3", User{ScimID: "u3"}.Key())
}

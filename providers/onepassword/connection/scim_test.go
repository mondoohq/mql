// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: SCIM ListResponse (RFC 7644 section 3.4.2) of core Users
// (RFC 7643 section 4.1) carrying the attributes 1Password documents at
// https://support.1password.com/provisioning-other/ (userName, emails,
// displayName, name, active), served in two pages of one.
var scimUserPages = []string{
	`{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"itemsPerPage":1,"startIndex":1,"Resources":[
		{"id":"u1","userName":"wendy@example.com","displayName":"Wendy Appleseed","emails":[{"value":"wendy@example.com","primary":true}],"active":true,"meta":{"created":"2024-01-15T10:30:00Z","lastModified":"2024-02-01T00:00:00Z"}}]}`,
	`{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"itemsPerPage":1,"startIndex":2,"Resources":[
		{"id":"u2","userName":"riley@example.com","name":{"givenName":"Riley","familyName":"Smith"},"active":false}]}`,
}

// Synthetic: SCIM core Group (RFC 7643 section 4.2 and 8.4) with members.
const scimGroups = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"itemsPerPage":100,"startIndex":1,"Resources":[
	{"id":"g1","displayName":"Engineering","members":[{"value":"u1","display":"Wendy Appleseed"},{"value":"u2"},{"value":"gone"}],"meta":{"created":"2024-01-20T00:00:00Z"}}]}`

func scimServer(t *testing.T, starts *[]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer scim-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/scim/v2/Users":
			*starts = append(*starts, r.URL.Query().Get("startIndex"))
			if r.URL.Query().Get("startIndex") == "2" {
				_, _ = w.Write([]byte(scimUserPages[1]))
				return
			}
			_, _ = w.Write([]byte(scimUserPages[0]))
		case "/scim/v2/Groups":
			_, _ = w.Write([]byte(scimGroups))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// Synthetic: the scimUserPages fixture.
func TestScimUsersAsUsers(t *testing.T) {
	var starts []string
	srv := scimServer(t, &starts)
	defer srv.Close()
	conn := testConn(t, srv, Options{ScimURL: srv.URL + "/scim/v2", ScimToken: "scim-token"})

	users, err := conn.ListUsers(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"1", "2"}, starts)
	require.Len(t, users, 2)

	assert.Equal(t, User{ScimID: "u1", Email: "wendy@example.com", DisplayName: "Wendy Appleseed", State: "ACTIVE", CreatedAt: users[0].CreatedAt, Source: "scim"}, users[0])
	require.NotNil(t, users[0].CreatedAt)
	assert.Equal(t, "SUSPENDED", users[1].State)
	assert.Equal(t, "Riley Smith", users[1].DisplayName)
	assert.Equal(t, "riley@example.com", users[1].Email)
	assert.Nil(t, users[1].CreatedAt)
}

// Synthetic: a server claiming more results than it returns.
func TestScimEmptyPageStops(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Synthetic: a server claiming more results than it returns.
		_, _ = w.Write([]byte(`{"totalResults":50,"Resources":[]}`))
	}))
	defer srv.Close()
	conn := testConn(t, srv, Options{ScimURL: srv.URL, ScimToken: "t"})
	groups, err := conn.ListScimGroups(context.Background())
	assert.ErrorIs(t, err, llx.ErrMalformedData)
	assert.ErrorContains(t, err, "0 of 50 results")
	assert.Nil(t, groups, "a cut-short list is not returned")
	assert.Equal(t, 1, calls)
}

// Synthetic: SCIM user records with and without a primary email.
func TestScimUserFields(t *testing.T) {
	decode := func(s string) ScimUser {
		var u ScimUser
		require.NoError(t, json.Unmarshal([]byte(s), &u))
		return u
	}
	// Synthetic: the primary email wins over userName.
	assert.Equal(t, "work@example.com", decode(`{"userName":"wendy","emails":[{"value":"home@example.com"},{"value":"work@example.com","primary":true}]}`).Email())
	// Synthetic: no primary, userName is an address.
	assert.Equal(t, "wendy@example.com", decode(`{"userName":"wendy@example.com","emails":[{"value":"other@example.com"}]}`).Email())
	// Synthetic: no primary, userName is not an address.
	assert.Equal(t, "other@example.com", decode(`{"userName":"wendy","emails":[{"value":"other@example.com"}]}`).Email())
	// Synthetic: absent active means unknown state, not suspended.
	assert.Equal(t, "", decode(`{"id":"x","userName":"a@b.c"}`).toUser().State)
	assert.Equal(t, "Formatted Name", decode(`{"name":{"formatted":"Formatted Name","givenName":"G"}}`).toUser().DisplayName)
}

// Synthetic: the group and users of scimServer, against users read from
// provisioning and from the Users API.
func TestMemberUsers(t *testing.T) {
	var starts []string
	srv := scimServer(t, &starts)
	defer srv.Close()
	conn := testConn(t, srv, Options{ScimURL: srv.URL + "/scim/v2", ScimToken: "scim-token"})
	ctx := context.Background()

	groups, err := conn.ListScimGroups(ctx)
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.Equal(t, "Engineering", groups[0].DisplayName)
	require.NotNil(t, groups[0].Meta.Created)
	assert.Nil(t, groups[0].Meta.LastModified)

	scimUsers, err := conn.ListScimUsers(ctx)
	require.NoError(t, err)
	idx := NewScimUserIndex(scimUsers)

	// Users read from provisioning resolve by ID; the unknown member is dropped.
	scimSourced, err := conn.Users(ctx)
	require.NoError(t, err)
	members := MemberUsers(groups[0], idx, scimSourced)
	require.Len(t, members, 2)
	assert.Equal(t, "u1", members[0].ScimID)
	assert.Equal(t, "u2", members[1].ScimID)
	assert.Empty(t, members[0].ID, "provisioning does not serve the 1Password UUID")

	byUser, err := conn.GroupsByUser(ctx)
	require.NoError(t, err)
	assert.Len(t, byUser["scim:u1"], 1)
	assert.Len(t, byUser["scim:u2"], 1)
	assert.Len(t, byUser, 2, "the unknown member has no entry")

	// Users read from the Users API carry other IDs and resolve by email.
	apiSourced := NewUserIndex([]User{
		{ID: "IR7VJHJ36JHINBFAD7V2T5MP3E", Email: "Wendy@example.com", Source: "users-api"},
		{ID: "u2", Email: "someone-else@example.com", Source: "users-api"},
	})
	members = MemberUsers(groups[0], idx, apiSourced)
	require.Len(t, members, 1, "a Users API ID equal to a SCIM ID is not a match")
	assert.Equal(t, "IR7VJHJ36JHINBFAD7V2T5MP3E", members[0].ID)

	// The groups of a Users API user are keyed by its UUID.
	byAPIUser := groupsByUser(groups, idx, apiSourced)
	assert.Len(t, byAPIUser["IR7VJHJ36JHINBFAD7V2T5MP3E"], 1)
	assert.Empty(t, byAPIUser["u2"])

	// The provisioning ID of a Users API user, matched by email.
	scimID, err := conn.ScimIDOf(ctx, User{ID: "IR7VJHJ36JHINBFAD7V2T5MP3E", Email: "WENDY@example.com"})
	require.NoError(t, err)
	assert.Equal(t, "u1", scimID)
	scimID, err = conn.ScimIDOf(ctx, User{ID: "X", Email: "nobody@example.com"})
	require.NoError(t, err)
	assert.Empty(t, scimID)
}

// Synthetic: a SCIM server that always announces more results and always
// serves one; no target showed this.
func TestScimListTooManyPages(t *testing.T) {
	defer func(n int) { maxPages = n }(maxPages)
	maxPages = 3
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"totalResults":1000,"Resources":[{"id":"g"}]}`))
	}))
	defer srv.Close()
	conn := testConn(t, srv, Options{ScimURL: srv.URL, ScimToken: "t"})
	groups, err := conn.ListScimGroups(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not end after 3 pages (3 results)")
	assert.Nil(t, groups, "a cut-short list is not returned")
	assert.Equal(t, 3, calls)
}

// Synthetic: provisioned users with a mixed-case and a duplicate email.
func TestScimUserIndex(t *testing.T) {
	ix := NewScimUserIndex([]ScimUser{
		{ID: "u1", UserName: "Wendy@Example.com"},
		{ID: "u2", UserName: "wendy@example.com"},
		{ID: "u3", UserName: "riley"},
	})
	require.NotNil(t, ix.ByEmail("WENDY@example.com"))
	assert.Equal(t, "u1", ix.ByEmail("WENDY@example.com").ID, "the first user of a duplicate email wins")
	assert.Equal(t, "u2", ix.ByID("u2").ID)
	assert.Nil(t, ix.ByID("nope"))
	assert.Nil(t, ix.ByEmail(""))
}

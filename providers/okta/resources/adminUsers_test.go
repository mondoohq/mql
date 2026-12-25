// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/okta/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// oktaStandIn answers each request URI (path plus query) with a canned body and
// records the requests. A body holding an errorCode is sent with status.
type oktaStandIn struct {
	bodies   map[string]string
	links    map[string]string
	status   int
	requests []string
}

func (s *oktaStandIn) runtime(t *testing.T) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests = append(s.requests, r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		body, ok := s.bodies[r.URL.RequestURI()]
		switch {
		case !ok:
			w.WriteHeader(http.StatusNotFound)
			body = `{"errorCode":"E0000007","errorSummary":"Not found: Resource not found"}`
		case strings.Contains(body, "errorCode"):
			w.WriteHeader(s.status)
		}
		if link := s.links[r.URL.RequestURI()]; link != "" {
			w.Header().Add("Link", "<https://"+r.Host+link+`>; rel="next"`)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	host := strings.TrimPrefix(srv.URL, "https://")
	conn, err := connection.NewOktaConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:        "okta",
		Options:     map[string]string{"organization": host},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("test-token")}},
	})
	require.NoError(t, err)
	config := conn.Client().GetConfig()
	config.Host = host
	config.HTTPClient = srv.Client()
	conn.ApiExtension().HTTPClient = srv.Client()
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

const (
	assigneesPath = "/api/v1/iam/assignees/users"
	userAnna      = "00u118oQYT4TBGuay0g4"
	userBen       = "00ur32Vg0fvpyHZeQ0g3"
)

// assignee is one entry of the response example in Okta's API specification.
func assignee(id string) string {
	return `{"id":"` + id + `","orn":"orn:okta:directory:00o5rb5mt2H3d1TJd0h7:users:` + id + `",
		"_links":{"self":{"href":"http://example.okta.com/api/v1/users/` + id + `"},
		"roles":{"href":"http://example.okta.com/api/v1/users/` + id + `/roles"}}}`
}

func adminUserIDs(list []any) []string {
	ids := []string{}
	for _, u := range list {
		ids = append(ids, u.(*mqlOktaAdminUser).Id.Data)
	}
	return ids
}

// The page shape, with the next link in the body and an http scheme in it, is
// the response example in Okta's API specification.
func TestOktaAdminUsersFollowsBodyPagination(t *testing.T) {
	s := &oktaStandIn{bodies: map[string]string{
		assigneesPath: `{"value":[` + assignee(userAnna) + `],
			"_links":{"next":{"href":"http://example.okta.com` + assigneesPath + `?after=` + userAnna + `&limit=1"}}}`,
		// The second page repeats a user, which must not be listed twice.
		assigneesPath + "?after=" + userAnna: `{"value":[` + assignee(userAnna) + `,` + assignee(userBen) + `]}`,
	}}

	list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).adminUsers()
	require.NoError(t, err)
	assert.Equal(t, []string{userAnna, userBen}, adminUserIDs(list))
	assert.Len(t, s.requests, 2, "listing the administrators must not read users or roles")
}

// Synthetic: the next link in the response header, as other Okta collections
// send it.
func TestOktaAdminUsersFollowsHeaderPagination(t *testing.T) {
	s := &oktaStandIn{
		bodies: map[string]string{
			assigneesPath:               `{"value":[` + assignee(userAnna) + `]}`,
			assigneesPath + "?after=p2": `{"value":[` + assignee(userBen) + `]}`,
		},
		links: map[string]string{assigneesPath: assigneesPath + "?after=p2"},
	}

	list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).adminUsers()
	require.NoError(t, err)
	assert.Equal(t, []string{userAnna, userBen}, adminUserIDs(list))
}

func TestOktaAdminUsersEmpty(t *testing.T) {
	s := &oktaStandIn{bodies: map[string]string{assigneesPath: `{"value":[]}`}}
	list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).adminUsers()
	require.NoError(t, err)
	assert.Empty(t, list)
	assert.NotNil(t, list)
}

func TestOktaAdminUsersRefused(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"missing permission", http.StatusForbidden, `{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action"}`, llx.ErrForbidden},
		{"invalid token", http.StatusUnauthorized, oktaInvalidTokenBody, llx.ErrUnauthenticated},
		{"feature not in the plan", http.StatusUnauthorized, oktaFeatureNotEnabledBody, llx.ErrNotApplicable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &oktaStandIn{status: tt.status, bodies: map[string]string{assigneesPath: tt.body}}
			list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).adminUsers()
			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, list)
		})
	}
}

// Synthetic: answers that would otherwise pass for a complete list of
// administrators; no org showed these.
func TestOktaAdminUsersRejectsUnfinishedWalk(t *testing.T) {
	loop := `{"value":[` + assignee(userAnna) + `],"_links":{"next":{"href":"https://example.okta.com` + assigneesPath + `?after=p2"}}}`
	tests := map[string]map[string]string{
		"repeated cursor": {assigneesPath: loop, assigneesPath + "?after=p2": loop},
		"next link without a cursor": {
			assigneesPath: `{"value":[],"_links":{"next":{"href":"https://example.okta.com` + assigneesPath + `"}}}`,
		},
		"entry without an id": {assigneesPath: `{"value":[{"orn":"orn:okta:directory:00o1:users:x"}]}`},
	}
	for name, bodies := range tests {
		t.Run(name, func(t *testing.T) {
			s := &oktaStandIn{bodies: bodies}
			list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).adminUsers()
			require.ErrorIs(t, err, llx.ErrMalformedData)
			assert.Nil(t, list)
		})
	}
}

// Okta's specification shows the same assignment id for every holder of a
// standard role that can be scoped: IFIFAX2BIRGUSTQ is APP_ADMIN in base32.
func TestOktaAdminUserRoles(t *testing.T) {
	role := func(id, kind, roleType, created string) string {
		return `{"id":"` + id + `","label":"` + roleType + `","type":"` + roleType + `","status":"ACTIVE",
			"created":"` + created + `","lastUpdated":"` + created + `","assignmentType":"` + kind + `"}`
	}
	s := &oktaStandIn{bodies: map[string]string{
		assigneesPath: `{"value":[` + assignee(userAnna) + `,` + assignee(userBen) + `]}`,
		"/api/v1/users/" + userAnna + "/roles": `[` + role("ra1b8anIk7rx7em7L0g4", "USER", "SUPER_ADMIN", "2015-09-06T15:28:47.000Z") + `,` +
			role("IFIFAX2BIRGUSTQ", "USER", "APP_ADMIN", "2019-02-06T16:17:40.000Z") + `]`,
		"/api/v1/users/" + userBen + "/roles": `[` + role("IFIFAX2BIRGUSTQ", "GROUP", "APP_ADMIN", "2024-05-01T10:00:00.000Z") + `]`,
		"/api/v1/users/" + userAnna:           `{"id":"` + userAnna + `","status":"ACTIVE","profile":{"login":"anna@example.com"}}`,
	}}

	list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).adminUsers()
	require.NoError(t, err)
	require.Len(t, list, 2)
	anna, ben := list[0].(*mqlOktaAdminUser), list[1].(*mqlOktaAdminUser)

	annaRoles, benRoles := anna.GetRoles(), ben.GetRoles()
	require.NoError(t, annaRoles.Error)
	require.NoError(t, benRoles.Error)
	require.Len(t, annaRoles.Data, 2)
	require.Len(t, benRoles.Data, 1)

	assert.Equal(t, "SUPER_ADMIN", annaRoles.Data[0].(*mqlOktaRole).Type.Data)
	annaApp, benApp := annaRoles.Data[1].(*mqlOktaRole), benRoles.Data[0].(*mqlOktaRole)
	assert.Equal(t, "USER", annaApp.AssignmentType.Data)
	assert.Equal(t, 2019, annaApp.Created.Data.Year())
	assert.Equal(t, userAnna, annaApp.cacheUserID)
	assert.Equal(t, "GROUP", benApp.AssignmentType.Data)
	assert.Equal(t, 2024, benApp.Created.Data.Year())
	assert.Equal(t, userBen, benApp.cacheUserID)
	assert.Equal(t, "IFIFAX2BIRGUSTQ", benApp.Id.Data)

	user := anna.GetUser()
	require.NoError(t, user.Error)
	assert.Equal(t, "ACTIVE", user.Data.Status.Data)

	// Okta no longer has the second account.
	gone := ben.GetUser()
	require.NoError(t, gone.Error)
	assert.True(t, gone.IsNull())
}

func TestOktaAdminUserRolesRefused(t *testing.T) {
	s := &oktaStandIn{status: http.StatusForbidden, bodies: map[string]string{
		assigneesPath:                          `{"value":[` + assignee(userAnna) + `]}`,
		"/api/v1/users/" + userAnna + "/roles": `{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action"}`,
	}}
	list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).adminUsers()
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.ErrorIs(t, list[0].(*mqlOktaAdminUser).GetRoles().Error, llx.ErrForbidden)
}

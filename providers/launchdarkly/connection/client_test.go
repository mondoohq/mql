// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// testConn returns a connection whose client talks to srv.
func testConn(srv *httptest.Server) *LaunchdarklyConnection {
	return &LaunchdarklyConnection{
		apiHost: srv.URL,
		client:  NewClient(srv.URL, "api-test-token", srv.Client().Transport),
	}
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

// memberJSON renders one member as GET /api/v2/members answers it.
// Synthetic: from https://launchdarkly.com/docs/api/account-members/get-members
func memberJSON(i int) string {
	return fmt.Sprintf(`{"_links":{},"_id":"member-%d","role":"reader","email":"m%d@example.com",
"_pendingInvite":false,"_verified":true,"customRoles":[],"mfa":"enabled","_lastSeen":1700000000000,"creationDate":1600000000000}`, i, i)
}

func TestListMembersWalksOffsets(t *testing.T) {
	// Synthetic: from https://launchdarkly.com/docs/api/account-members/get-members;
	// 150 members answered in pages of 100.
	const total = 150
	var offsets []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v2/members", r.URL.Path)
		assert.Equal(t, "api-test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "customRoles,roleAttributes", r.URL.Query().Get("expand"))
		offsets = append(offsets, r.URL.Query().Get("offset"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var items []string
		for i := offset; i < total && i < offset+limit; i++ {
			items = append(items, memberJSON(i))
		}
		writeJSON(w, fmt.Sprintf(`{"items":[%s],"_links":{},"totalCount":%d}`, strings.Join(items, ","), total))
	}))
	defer srv.Close()

	members, err := testConn(srv).ListMembers(context.Background())
	require.NoError(t, err)
	require.Len(t, members, total)
	assert.Equal(t, "member-0", members[0].Id)
	assert.Equal(t, "member-149", members[149].Id)
	assert.Equal(t, []string{"0", "100"}, offsets)
}

func TestListTeamsExpandsRolesAndMaintainers(t *testing.T) {
	// Synthetic: from https://launchdarkly.com/docs/api/teams/get-teams
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v2/teams", r.URL.Path)
		assert.Equal(t, "roleAttributes,roles,maintainers", r.URL.Query().Get("expand"))
		writeJSON(w, `{"totalCount":1,"items":[{"key":"platform","roles":{"totalCount":1,"items":[{"key":"admins"}]},
"maintainers":{"totalCount":1,"items":[{"_links":{},"_id":"m-1","role":"admin","email":"a@example.com"}]}}]}`)
	}))
	defer srv.Close()

	teams, err := testConn(srv).ListTeams(context.Background())
	require.NoError(t, err)
	require.Len(t, teams, 1)
	require.NotNil(t, teams[0].Roles)
	assert.Equal(t, "admins", teams[0].Roles.Items[0].GetKey())
	require.NotNil(t, teams[0].Maintainers)
	assert.Equal(t, "m-1", teams[0].Maintainers.Items[0].Id)
}

func TestPaginateFollowsTheTotalPastAShortPage(t *testing.T) {
	// Synthetic: a server that caps its pages at 50 items below the
	// requested 100 and reports a total of 120; no target showed this.
	const total, capped = 120, 50
	var offsets []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offsets = append(offsets, r.URL.Query().Get("offset"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		var items []string
		for i := offset; i < total && i < offset+capped; i++ {
			items = append(items, memberJSON(i))
		}
		writeJSON(w, fmt.Sprintf(`{"items":[%s],"_links":{},"totalCount":%d}`, strings.Join(items, ","), total))
	}))
	defer srv.Close()

	members, err := testConn(srv).ListMembers(context.Background())
	require.NoError(t, err)
	require.Len(t, members, total)
	assert.Equal(t, "member-119", members[119].Id)
	assert.Equal(t, []string{"0", "50", "100"}, offsets)
}

func TestPaginateStopsOnAShortPageWithoutTotal(t *testing.T) {
	// Synthetic: a listing that reports no total; no target showed this.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeJSON(w, `{"items":[`+memberJSON(1)+`],"_links":{}}`)
	}))
	defer srv.Close()

	members, err := testConn(srv).ListMembers(context.Background())
	require.NoError(t, err)
	assert.Len(t, members, 1)
	assert.Equal(t, 1, calls)
}

func TestPaginateStopsOnAnEmptyPageBelowTheTotal(t *testing.T) {
	// Synthetic: a total that overstates the items the server answers; no
	// target showed this.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("offset") == "0" {
			writeJSON(w, `{"items":[`+memberJSON(1)+`],"_links":{},"totalCount":500}`)
			return
		}
		writeJSON(w, `{"items":[],"_links":{},"totalCount":500}`)
	}))
	defer srv.Close()

	members, err := testConn(srv).ListMembers(context.Background())
	require.NoError(t, err)
	assert.Len(t, members, 1)
	assert.Equal(t, 2, calls)
}

func TestPaginateStopsAServerThatIgnoresTheOffset(t *testing.T) {
	// Synthetic: a server that answers the same full page for every offset
	// and no total; no target showed this.
	old := maxPages
	maxPages = 5
	defer func() { maxPages = old }()

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		items := make([]string, pageSize)
		for i := range items {
			items[i] = memberJSON(i)
		}
		writeJSON(w, `{"items":[`+strings.Join(items, ",")+`],"_links":{}}`)
	}))
	defer srv.Close()

	_, err := testConn(srv).ListMembers(context.Background())
	assert.ErrorIs(t, err, errTooManyPages)
	assert.Equal(t, 5, calls)
}

func TestPaginateClassifiesARefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"code":"forbidden","message":"Access to the requested resource was denied"}`)
	}))
	defer srv.Close()

	_, err := testConn(srv).ListCustomRoles(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

func TestRefusalNamesTheRoleAction(t *testing.T) {
	// Synthetic: a 403 for every call; the role actions come from
	// https://launchdarkly.com/docs/home/account/role-actions.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"code":"forbidden","message":"Access to the requested resource was denied"}`)
	}))
	defer srv.Close()
	c := testConn(srv)
	ctx := context.Background()

	permissions := func(err error) []string {
		t.Helper()
		var e *llx.Error
		require.ErrorAs(t, err, &e)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, e.Kind)
		return e.Permissions
	}

	_, err := c.ListProjects(ctx)
	assert.Equal(t, []string{"viewProject"}, permissions(err))
	_, err = c.ListEnvironments(ctx, "default")
	assert.Equal(t, []string{"viewProject"}, permissions(err))
	_, err = c.ListFeatureFlags(ctx, "default")
	assert.Equal(t, []string{"viewProject"}, permissions(err))
	_, err = c.ListTeams(ctx)
	assert.Equal(t, []string{"viewTeam"}, permissions(err))
	_, err = c.ListTeamMaintainers(ctx, "platform")
	assert.Equal(t, []string{"viewTeam"}, permissions(err))
	_, err = c.ListTeamRoles(ctx, "platform")
	assert.Equal(t, []string{"viewTeam"}, permissions(err))
	_, err = c.GetIPAllowlist(ctx)
	assert.Equal(t, []string{"viewIpAllowlist"}, permissions(err))
	// LaunchDarkly has no view action for members, so none is named.
	_, err = c.ListMembers(ctx)
	assert.Empty(t, permissions(err))
}

func TestGetIPAllowlistOnAPlanWithoutIt(t *testing.T) {
	// Synthetic: the API reference does not document the answer of an
	// account whose plan lacks the IP allowlist; this follows the documented
	// error shape; no account showed this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"code":"forbidden","message":"The IP allowlist is an Enterprise feature. Upgrade your plan to use it."}`)
	}))
	defer srv.Close()

	_, err := testConn(srv).GetIPAllowlist(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
}

func TestListAccessTokensAsksForAllTokens(t *testing.T) {
	// Synthetic: from https://launchdarkly.com/docs/api/access-tokens/get-tokens
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v2/tokens", r.URL.Path)
		assert.Equal(t, "true", r.URL.Query().Get("showAll"))
		writeJSON(w, `{"items":[{"_id":"tok-1","ownerId":"acct","memberId":"member-1","name":"ci",
"creationDate":1600000000000,"lastModified":1600000000000,"role":"admin","token":"1234","serviceToken":true,
"_links":{},"defaultApiVersion":20240415,"lastUsed":1650000000000}],"totalCount":1}`)
	}))
	defer srv.Close()

	tokens, err := testConn(srv).ListAccessTokens(context.Background())
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	assert.Equal(t, "admin", tokens[0].GetRole())
	assert.True(t, tokens[0].GetServiceToken())
	assert.Equal(t, int64(1650000000000), tokens[0].GetLastUsed())
}

func TestListFeatureFlagsIncludesArchived(t *testing.T) {
	// Synthetic: from https://launchdarkly.com/docs/api/feature-flags/get-feature-flags;
	// the unfiltered listing answers live flags, the state:archived filter
	// the archived ones. "both" is answered by both, which no target showed.
	var filters []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v2/flags/default", r.URL.Path)
		assert.Equal(t, "true", r.URL.Query().Get("summary"))
		filter := r.URL.Query().Get("filter")
		filters = append(filters, filter)
		flag := func(key string, archived bool) string {
			return fmt.Sprintf(`{"name":"%[1]s","kind":"boolean","key":"%[1]s","_version":1,"creationDate":1600000000000,
"variations":[],"temporary":true,"tags":[],"_links":{},"experiments":{"baselineIdx":0,"items":[]},
"customProperties":{},"archived":%[2]t}`, key, archived)
		}
		switch filter {
		case "":
			writeJSON(w, `{"items":[`+flag("live", false)+`,`+flag("both", false)+`],"_links":{},"totalCount":2}`)
		case "state:archived":
			writeJSON(w, `{"items":[`+flag("old", true)+`,`+flag("both", true)+`],"_links":{},"totalCount":2}`)
		default:
			t.Errorf("unexpected filter %q", filter)
		}
	}))
	defer srv.Close()

	flags, err := testConn(srv).ListFeatureFlags(context.Background(), "default")
	require.NoError(t, err)
	keys := []string{}
	for _, f := range flags {
		keys = append(keys, f.Key)
	}
	assert.Equal(t, []string{"live", "both", "old"}, keys)
	assert.True(t, flags[2].Archived)
	assert.Equal(t, []string{"", "state:archived"}, filters)
}

func TestGetIPAllowlistUsesTheBetaAPI(t *testing.T) {
	// Synthetic: from https://launchdarkly.com/docs/api/ip-allowlist-beta/get-ip-allowlist
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v2/account/ip-allowlist", r.URL.Path)
		assert.Equal(t, "beta", r.Header.Get("LD-API-Version"))
		writeJSON(w, `{"sessionAllowlistEnabled":true,"apiTokenAllowlistEnabled":false,"totalCount":1,
"entries":[{"_id":"e1","ipAddress":"203.0.113.0/24","description":"office","_createdAt":1700000000000,"_updatedAt":1700000000000}]}`)
	}))
	defer srv.Close()

	al, err := testConn(srv).GetIPAllowlist(context.Background())
	require.NoError(t, err)
	assert.True(t, al.SessionAllowlistEnabled)
	assert.False(t, al.APITokenAllowlistEnabled)
	require.Len(t, al.Entries, 1)
	assert.Equal(t, "203.0.113.0/24", al.Entries[0].IpAddress)
}

func TestListAuditLogFollowsNextLinks(t *testing.T) {
	// Synthetic: from https://launchdarkly.com/docs/api/audit-log/get-audit-log-entries;
	// three pages linked through the before parameter of their next links.
	pages := map[string]string{
		"":     `{"items":[{"_links":{},"_id":"a","_accountId":"acct","date":3000,"accesses":[],"kind":"flag","name":"f","description":"","shortDescription":"s"}],"_links":{"next":{"href":"/api/v2/auditlog?after=1&before=2999&limit=20"}}}`,
		"2999": `{"items":[{"_links":{},"_id":"b","_accountId":"acct","date":2000,"accesses":[],"kind":"member","name":"m","description":"","shortDescription":"s"}],"_links":{"next":{"href":"/api/v2/auditlog?after=1&before=1999&limit=20"}}}`,
		"1999": `{"items":[{"_links":{},"_id":"c","_accountId":"acct","date":1000,"accesses":[],"kind":"token","name":"t","description":"","shortDescription":"s"}],"_links":{}}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v2/auditlog", r.URL.Path)
		assert.Equal(t, "1", r.URL.Query().Get("after"))
		body, ok := pages[r.URL.Query().Get("before")]
		require.True(t, ok, "unexpected before %q", r.URL.Query().Get("before"))
		writeJSON(w, body)
	}))
	defer srv.Close()

	entries, truncated, err := testConn(srv).ListAuditLog(context.Background(), 1, 100)
	require.NoError(t, err)
	require.Len(t, entries, 3)
	assert.Equal(t, "c", entries[2].Id)
	assert.False(t, truncated)

	limited, truncated, err := testConn(srv).ListAuditLog(context.Background(), 1, 2)
	require.NoError(t, err)
	assert.Len(t, limited, 2)
	assert.True(t, truncated, "a window with more entries than the limit is truncated")

	exact, truncated, err := testConn(srv).ListAuditLog(context.Background(), 1, 3)
	require.NoError(t, err)
	assert.Len(t, exact, 3)
	assert.False(t, truncated, "a window with exactly limit entries is complete")
}

func TestListAuditLogStopsWhenTheCursorDoesNotMove(t *testing.T) {
	// Synthetic: a next link that points at the page just read; no target
	// showed this.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeJSON(w, `{"items":[{"_links":{},"_id":"a","_accountId":"acct","date":3000,"accesses":[],"kind":"flag","name":"f","description":"","shortDescription":"s"}],"_links":{"next":{"href":"/api/v2/auditlog?before=2999"}}}`)
	}))
	defer srv.Close()

	_, _, err := testConn(srv).ListAuditLog(context.Background(), 1, 100)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

func TestNextBefore(t *testing.T) {
	href := func(s string) *string { return &s }
	cases := []struct {
		name  string
		links map[string]ldapi.Link
		want  int64
		ok    bool
	}{
		{"no next link", map[string]ldapi.Link{}, 0, false},
		{"next link without before", map[string]ldapi.Link{"next": {Href: href("/api/v2/auditlog?limit=20")}}, 0, false},
		{"next link with before", map[string]ldapi.Link{"next": {Href: href("/api/v2/auditlog?before=1700000000000")}}, 1700000000000, true},
		{"empty href", map[string]ldapi.Link{"next": {Href: href("")}}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := nextBefore(c.links)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

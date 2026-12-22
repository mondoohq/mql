// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV1"
	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
)

func testUser(id, handle, email string) datadogV2.User {
	attrs := datadogV2.NewUserAttributes()
	attrs.SetHandle(handle)
	attrs.SetEmail(email)

	u := datadogV2.NewUser()
	u.SetId(id)
	u.SetAttributes(*attrs)
	return *u
}

func TestUserIndexLookup(t *testing.T) {
	users := []datadogV2.User{
		testUser("id-1", "Alice@Example.com", "Alice@Example.com"),
		testUser("id-2", "bob", "bob@example.com"),
	}
	idx := newUserIndex(users)

	tests := []struct {
		name   string
		ref    string
		wantId string
		wantOk bool
	}{
		{"by id", "id-1", "id-1", true},
		{"by handle", "bob", "id-2", true},
		{"by email", "bob@example.com", "id-2", true},
		// Datadog echoes back whatever casing was entered, so a monitor's
		// creator email may not match the casing on the user record.
		{"by email, different casing", "ALICE@example.com", "id-1", true},
		{"by handle, different casing", "BOB", "id-2", true},
		{"unknown", "carol@example.com", "", false},
		{"empty", "", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := idx.lookup(tc.ref)
			if ok != tc.wantOk {
				t.Fatalf("expected ok %v, got %v", tc.wantOk, ok)
			}
			if !tc.wantOk {
				return
			}
			if got.GetId() != tc.wantId {
				t.Fatalf("expected user %q, got %q", tc.wantId, got.GetId())
			}
		})
	}
}

// Synthetic: the documented shape of a user, with and without the sign-in
// attributes; no target showed these.
func TestUserArgsSignIn(t *testing.T) {
	args := userArgs(decodeAs[datadogV2.User](t, `{"id":"u1","type":"users","attributes":{
		"mfa_enabled":true,"last_login_time":"2026-01-02T03:04:05Z"}}`))
	if v := args["twoFactorEnabled"].Value; v != true {
		t.Errorf("expected twoFactorEnabled true, got %v", v)
	}
	login, ok := args["lastLoginAt"].Value.(*time.Time)
	if !ok || login == nil || !login.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("unexpected lastLoginAt %v", args["lastLoginAt"].Value)
	}

	args = userArgs(decodeAs[datadogV2.User](t, `{"id":"u2","type":"users","attributes":{
		"mfa_enabled":false,"last_login_time":null}}`))
	if v := args["twoFactorEnabled"].Value; v != false {
		t.Errorf("expected twoFactorEnabled false, got %v", v)
	}
	if login, _ := args["lastLoginAt"].Value.(*time.Time); login != nil {
		t.Errorf("expected a null lastLoginAt for a user that never logged in, got %v", login)
	}

	args = userArgs(decodeAs[datadogV2.User](t, `{"id":"u3","type":"users","attributes":{}}`))
	if v := args["twoFactorEnabled"].Value; v != nil {
		t.Errorf("expected an unreported second factor to be null, got %v", v)
	}
}

// A nil index must report a miss rather than panic: resolveUserRef reaches it
// through a fetch that returns nil when the users API is forbidden.
func TestUserIndexLookupNil(t *testing.T) {
	var idx *userIndex
	if _, ok := idx.lookup("id-1"); ok {
		t.Fatal("expected a miss for a nil index")
	}
}

// Users without a handle or email must not collide on the empty-string key,
// which would make an unrelated reference resolve to the wrong account.
func TestUserIndexSkipsEmptyKeys(t *testing.T) {
	idx := newUserIndex([]datadogV2.User{
		testUser("id-1", "", ""),
		testUser("id-2", "", ""),
	})
	if _, ok := idx.lookup(""); ok {
		t.Fatal("expected an empty reference to miss")
	}
	if len(idx.byHandle) != 0 || len(idx.byEmail) != 0 {
		t.Fatalf("expected no handle or email entries, got %d and %d", len(idx.byHandle), len(idx.byEmail))
	}
}

func TestUserRoleIds(t *testing.T) {
	roleData := datadogV2.NewRelationshipToRoleData()
	roleData.SetId("role-1")
	emptyRole := datadogV2.NewRelationshipToRoleData()

	roles := datadogV2.NewRelationshipToRoles()
	roles.SetData([]datadogV2.RelationshipToRoleData{*roleData, *emptyRole})

	rels := datadogV2.NewUserResponseRelationships()
	rels.SetRoles(*roles)

	u := testUser("id-1", "alice", "alice@example.com")
	u.SetRelationships(*rels)

	got := userRoleIds(u)
	if len(got) != 1 || got[0] != "role-1" {
		t.Fatalf("expected [role-1], got %v", got)
	}
}

// A user record with no relationships block must yield no role IDs rather than
// panic. The users API omits it entirely for some account types.
func TestUserRoleIdsMissingRelationships(t *testing.T) {
	if got := userRoleIds(testUser("id-1", "alice", "alice@example.com")); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	rels := datadogV2.NewUserResponseRelationships()
	u := testUser("id-2", "bob", "bob@example.com")
	u.SetRelationships(*rels)
	if got := userRoleIds(u); got != nil {
		t.Fatalf("expected nil for an empty relationships block, got %v", got)
	}
}

func TestUserTeamIds(t *testing.T) {
	teamData := datadogV2.NewRelationshipToUserTeamTeamData("team-1", datadogV2.USERTEAMTEAMTYPE_TEAM)
	userData := datadogV2.NewRelationshipToUserTeamUserData("user-1", datadogV2.USERTEAMUSERTYPE_USERS)

	rels := datadogV2.NewUserTeamRelationships()
	rels.SetTeam(*datadogV2.NewRelationshipToUserTeamTeam(*teamData))
	rels.SetUser(*datadogV2.NewRelationshipToUserTeamUser(*userData))

	membership := datadogV2.NewUserTeam("membership-1", datadogV2.USERTEAMTYPE_TEAM_MEMBERSHIPS)
	membership.SetRelationships(*rels)

	if got := userTeamId(*membership); got != "team-1" {
		t.Fatalf("expected team-1, got %q", got)
	}
	if got := userTeamUserId(*membership); got != "user-1" {
		t.Fatalf("expected user-1, got %q", got)
	}
}

// A membership with no relationships must return an empty ID, which the
// callers skip, rather than dereferencing a nil pointer.
func TestUserTeamIdsMissingRelationships(t *testing.T) {
	membership := datadogV2.NewUserTeam("membership-1", datadogV2.USERTEAMTYPE_TEAM_MEMBERSHIPS)
	if got := userTeamId(*membership); got != "" {
		t.Fatalf("expected an empty team ID, got %q", got)
	}
	if got := userTeamUserId(*membership); got != "" {
		t.Fatalf("expected an empty user ID, got %q", got)
	}

	membership.SetRelationships(*datadogV2.NewUserTeamRelationships())
	if got := userTeamId(*membership); got != "" {
		t.Fatalf("expected an empty team ID for an empty relationships block, got %q", got)
	}
	if got := userTeamUserId(*membership); got != "" {
		t.Fatalf("expected an empty user ID for an empty relationships block, got %q", got)
	}
}

func TestParseDatadogTime(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    time.Time
		wantNil bool
	}{
		{"RFC3339", "2024-01-02T03:04:05Z", time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC), false},
		// The v1 organization endpoint reports a space separated timestamp
		// that time.Parse(time.RFC3339, ...) rejects outright.
		{"space separated", "2024-01-02 03:04:05", time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC), false},
		{"date only", "2024-01-02", time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC), false},
		{"empty", "", time.Time{}, true},
		{"unparseable", "not-a-timestamp", time.Time{}, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDatadogTime(tc.input)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil, got %v", *got)
				}
				return
			}
			if got == nil {
				t.Fatal("expected a non-nil time")
			}
			if !got.Equal(tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, *got)
			}
		})
	}
}

func TestStringArg(t *testing.T) {
	args := map[string]*llx.RawData{
		"id":    llx.StringData("abc"),
		"empty": llx.StringData(""),
		"count": llx.IntData(3),
		"nil":   nil,
	}

	tests := []struct {
		name   string
		key    string
		want   string
		wantOk bool
	}{
		{"present", "id", "abc", true},
		{"missing", "absent", "", false},
		{"empty value", "empty", "", false},
		{"wrong type", "count", "", false},
		{"nil entry", "nil", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := stringArg(args, tc.key)
			if ok != tc.wantOk || got != tc.want {
				t.Fatalf("expected (%q, %v), got (%q, %v)", tc.want, tc.wantOk, got, ok)
			}
		})
	}
}

func TestTeamArgsMembershipFields(t *testing.T) {
	// Synthetic: a team provisioned from an identity provider, field names
	// from the SDK's TeamAttributes; no target showed this.
	team := decodeAs[datadogV2.Team](t, `{
		"id": "team-1",
		"type": "team",
		"attributes": {
			"handle": "payments",
			"name": "Payments",
			"is_open_membership": true,
			"is_managed": true,
			"provisioned_by": "saml",
			"handles": ["payments", "pay"]
		}
	}`)
	args := teamArgs(team)
	if got := args["openMembership"].Value; got != true {
		t.Fatalf("expected openMembership true, got %v", got)
	}
	if got := args["managed"].Value; got != true {
		t.Fatalf("expected managed true, got %v", got)
	}
	if got := args["provisionedBy"].Value; got != "saml" {
		t.Fatalf("unexpected provisionedBy %v", got)
	}
	if got := args["handles"].Value.([]any); len(got) != 2 || got[1] != "pay" {
		t.Fatalf("unexpected handles %v", got)
	}
}

func TestTeamArgsAbsentMembershipFieldsAreNull(t *testing.T) {
	// Synthetic: a team reporting none of the membership fields. An unknown
	// openMembership read as false would pass a check that no team is open.
	team := decodeAs[datadogV2.Team](t, `{"id":"team-2","type":"team","attributes":{"handle":"x","name":"X"}}`)
	args := teamArgs(team)
	for _, field := range []string{"openMembership", "managed", "provisionedBy", "handles"} {
		if v := args[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
}

func TestDashboardArchivedAt(t *testing.T) {
	// Synthetic: archived and live dashboards, field names from the SDK's
	// Dashboard; no target showed this.
	archived := decodeAs[datadogV1.Dashboard](t, `{"title":"old","layout_type":"ordered","widgets":[],"archived_at":"2026-03-04T05:06:07Z"}`)
	got := dashboardArchivedAt(archived)
	if got == nil || !got.Equal(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)) {
		t.Fatalf("unexpected archivedAt %v", got)
	}

	live := decodeAs[datadogV1.Dashboard](t, `{"title":"live","layout_type":"ordered","widgets":[],"archived_at":null}`)
	if got := dashboardArchivedAt(live); got != nil {
		t.Fatalf("expected a live dashboard to report no archive date, got %v", *got)
	}
}

func TestListTeamHierarchyMembersPaginates(t *testing.T) {
	const teamId = "11111111-1111-4111-8111-111111111111"
	const subTeamId = "22222222-2222-4222-8222-222222222222"
	size := int(teamHierarchyMemberPageSize)
	total := size + 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, teamId) {
			t.Errorf("expected the team id in the path, got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("filter[include_service_accounts]"); got != "true" {
			t.Errorf("expected service accounts to be included, got %q", got)
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page[number]"))
		start := page * size
		n := max(min(total-start, size), 0)
		// Synthetic: field names from the SDK's TeamHierarchyMembersResponse.
		// The first member is direct with a role, the rest come from a sub-team;
		// no target showed this.
		records := make([]string, 0, n)
		for i := range n {
			idx := start + i
			team, direct, role := subTeamId, "false", "null"
			if idx == 0 {
				team, direct, role = teamId, "true", `"admin"`
			}
			records = append(records, fmt.Sprintf(`{"id":"m-%d","type":"user_team_relationship",
				"attributes":{"is_direct":%s,"direct_role":%s,"provisioned_by":null,"provisioned_by_id":null},
				"relationships":{"team":{"data":{"id":%q,"type":"teams"}},"user":{"data":{"id":"00000000-0000-4000-8000-%012d","type":"users"}}}}`,
				idx, direct, role, team, idx))
		}
		fmt.Fprintf(w, `{"data":[%s],"links":{},"meta":{"page":{"type":"number_size","first_number":0,"number":%d,"size":%d,"total":%d,"last_number":null,"next_number":null,"prev_number":null}}}`,
			strings.Join(records, ","), page, size, total)
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	members, _, err := listTeamHierarchyMembers(ctx, datadogV2.NewTeamsApi(client), teamId)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != total {
		t.Fatalf("expected %d members, got %d", total, len(members))
	}

	args, userId, sourceTeam := teamEffectiveMemberArgs(teamId, members[0])
	if args["direct"].Value != true || args["directRole"].Value != "admin" {
		t.Fatalf("unexpected direct member %v %v", args["direct"].Value, args["directRole"].Value)
	}
	if userId != "00000000-0000-4000-8000-000000000000" || sourceTeam != teamId {
		t.Fatalf("unexpected references %q %q", userId, sourceTeam)
	}
	if v := args["provisionedBy"].Value; v != nil {
		t.Fatalf("expected null provisionedBy, got %v", v)
	}

	args, _, sourceTeam = teamEffectiveMemberArgs(teamId, members[1])
	if args["direct"].Value != false || args["directRole"].Value != nil {
		t.Fatalf("expected an inherited member without a role, got %v %v", args["direct"].Value, args["directRole"].Value)
	}
	if sourceTeam != subTeamId {
		t.Fatalf("expected the membership to come from the sub-team, got %q", sourceTeam)
	}
	other, _, _ := teamEffectiveMemberArgs(teamId, members[2])
	if args["__id"].Value == other["__id"].Value {
		t.Fatalf("expected distinct ids for distinct members, both %v", other["__id"].Value)
	}
}

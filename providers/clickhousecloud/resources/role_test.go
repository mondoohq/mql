// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: responses shaped as the public OpenAPI spec describes them; no
// live organization was read. The role list spans two pages, one actor names a
// user who is no longer a member, and one member holds a role the list does
// not return.
var accessRoutes = map[string]string{
	"/organizations/org1/roles": `{"result":[{
		"id":"r-admin","name":"Admin","type":"system","actors":["user/u1","user/u-gone","apiKey/k1"],
		"policies":[{"id":"p1","allowDeny":"ALLOW","permissions":["control-plane:organization:view"],"resources":["instance/*"]}],
		"createdAt":"2026-01-02T03:04:05Z"
	}],"nextCursor":"c2"}`,
	"/organizations/org1/roles?cursor=c2": `{"result":[{
		"id":"r-custom","name":"Reader","type":"custom","actors":["user/u2"],
		"policies":[
			{"allowDeny":"DENY","permissions":["a"],"resources":["instance/s1"],"tags":{"grants":["db1"],"roleV2":"sql-console-readonly"}},
			{"allowDeny":"ALLOW","permissions":["b"],"resources":["instance/s1"]},
			{"allowDeny":"ALLOW","permissions":["c"],"resources":["instance/s1"],"tags":{"grants":[]}}
		]
	}],"nextCursor":null}`,
	"/organizations/org1/members": `{"result":[
		{"userId":"u1","email":"jane@example.com","name":"Jane","role":"developer","joinedAt":"2026-03-26T20:51:16Z",
		 "assignedRoles":[{"roleId":"r-admin","roleName":"Admin","roleType":"system"},{"roleId":"r-new","roleName":"New","roleType":"custom"}]},
		{"userId":"u2","email":"joe@example.com","name":"Joe","role":"developer","assignedRoles":[]},
		{"userId":"u3","email":"ann@example.com","name":"Ann","role":"developer"}
	]}`,
	"/organizations/org1/keys":           `{"result":[{"id":"k0","name":"first"}],"nextCursor":"k2"}`,
	"/organizations/org1/keys?cursor=k2": `{"result":[{"id":"k1","name":"ci","assignedRoles":[{"roleId":"r-admin","roleName":"Admin","roleType":"system"}]}]}`,
	"/organizations/org1/invitations": `{"result":[{"id":"i1","email":"new@example.com","role":"admin","expireAt":"2026-04-02T20:51:16Z",
		"assignedRoles":[{"roleId":"r-custom","roleName":"Reader","roleType":"custom"}]}]}`,
}

func fakeOrg(t *testing.T, runtime *plugin.Runtime) *mqlClickhousecloudOrganization {
	t.Helper()
	res, err := CreateResource(runtime, "clickhousecloud.organization", map[string]*llx.RawData{
		"__id": llx.StringData("org1"), "id": llx.StringData("org1"),
	})
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	return res.(*mqlClickhousecloudOrganization)
}

func roleNamesOf(t *testing.T, v *plugin.TValue[[]any]) []string {
	t.Helper()
	if v.Error != nil {
		t.Fatalf("roles: %v", v.Error)
	}
	var names []string
	for _, r := range v.Data {
		names = append(names, r.(*mqlClickhousecloudRole).Name.Data)
	}
	return names
}

func TestRoles(t *testing.T) {
	org := fakeOrg(t, newFakeRuntime(t, accessRoutes))
	roles := org.GetRoles()
	if got := roleNamesOf(t, roles); !slices.Equal(got, []string{"Admin", "Reader"}) {
		t.Fatalf("roles = %v, want both pages", got)
	}

	admin := roles.Data[0].(*mqlClickhousecloudRole)
	members := admin.GetMembers()
	if members.Error != nil || len(members.Data) != 1 || members.Data[0].(*mqlClickhousecloudMember).UserId.Data != "u1" {
		t.Errorf("admin members = %v (err=%v), want only u1", members.Data, members.Error)
	}
	keys := admin.GetApiKeys()
	if keys.Error != nil || len(keys.Data) != 1 || keys.Data[0].(*mqlClickhousecloudApiKey).Id.Data != "k1" {
		t.Errorf("admin apiKeys = %v (err=%v), want k1 from the second page", keys.Data, keys.Error)
	}
	if len(admin.ActorIds.Data) != 3 {
		t.Errorf("actorIds = %v, want the unresolved user kept", admin.ActorIds.Data)
	}
	if !admin.UpdatedAt.IsNull() {
		t.Errorf("absent updatedAt is not null")
	}

	// Two policies without an ID must not share a cache entry.
	policies := roles.Data[1].(*mqlClickhousecloudRole).Policies.Data
	deny := policies[0].(*mqlClickhousecloudRolePolicy)
	allow := policies[1].(*mqlClickhousecloudRolePolicy)
	if deny.Effect.Data != "DENY" || allow.Effect.Data != "ALLOW" {
		t.Errorf("effects = %q, %q, want DENY, ALLOW", deny.Effect.Data, allow.Effect.Data)
	}
	if deny.SqlConsoleRole.Data != "sql-console-readonly" || !slices.Equal(deny.DatabaseGrants.Data, []any{"db1"}) {
		t.Errorf("tags = %q %v", deny.SqlConsoleRole.Data, deny.DatabaseGrants.Data)
	}
	if !allow.SqlConsoleRole.IsNull() {
		t.Errorf("absent sqlConsoleRole is not null")
	}
	if !allow.DatabaseGrants.IsNull() {
		t.Errorf("absent databaseGrants is not null")
	}
	if v := roles.Data[1].(*mqlClickhousecloudRole).Policies.Data[2].(*mqlClickhousecloudRolePolicy).DatabaseGrants; v.IsNull() || len(v.Data) != 0 {
		t.Errorf("empty databaseGrants = %v, null=%v, want an empty list", v.Data, v.IsNull())
	}
}

func TestAssignedRoles(t *testing.T) {
	org := fakeOrg(t, newFakeRuntime(t, accessRoutes))
	members := org.GetMembers()
	if members.Error != nil || len(members.Data) != 3 {
		t.Fatalf("members = %v (err=%v)", members.Data, members.Error)
	}
	jane := members.Data[0].(*mqlClickhousecloudMember)
	joe := members.Data[1].(*mqlClickhousecloudMember)
	ann := members.Data[2].(*mqlClickhousecloudMember)

	if got := roleNamesOf(t, jane.GetAssignedRoles()); !slices.Equal(got, []string{"Admin", "New"}) {
		t.Errorf("jane's roles = %v, want the unlisted role kept", got)
	}
	unlisted := jane.AssignedRoles.Data[1].(*mqlClickhousecloudRole)
	if unlisted.Type.Data != "custom" || !unlisted.Policies.IsNull() || !unlisted.GetMembers().IsNull() || !unlisted.GetApiKeys().IsNull() {
		t.Errorf("unlisted role invents values: %+v", unlisted)
	}
	if v := joe.GetAssignedRoles(); v.IsNull() || len(v.Data) != 0 {
		t.Errorf("empty assignments = %v, null=%v, want an empty list", v.Data, v.IsNull())
	}
	if v := ann.GetAssignedRoles(); !v.IsNull() {
		t.Errorf("absent assignments = %v, want null", v.Data)
	}
	if jane.JoinedAt.Data == nil || jane.JoinedAt.Data.Year() != 2026 || !joe.JoinedAt.IsNull() {
		t.Errorf("joinedAt = %v, %v", jane.JoinedAt.Data, joe.JoinedAt.Data)
	}

	invitations := org.GetInvitations()
	if invitations.Error != nil || len(invitations.Data) != 1 {
		t.Fatalf("invitations = %v (err=%v)", invitations.Data, invitations.Error)
	}
	inv := invitations.Data[0].(*mqlClickhousecloudInvitation)
	if got := roleNamesOf(t, inv.GetAssignedRoles()); !slices.Equal(got, []string{"Reader"}) {
		t.Errorf("invitation roles = %v", got)
	}
	if inv.ExpiresAt.Data == nil || inv.ExpiresAt.Data.Month() != 4 {
		t.Errorf("invitation expiresAt = %v", inv.ExpiresAt.Data)
	}
}

// Synthetic: API keys that lack one of the permissions. The shipped member and
// key lists stay empty, while the new fields report the refusal.
func TestAccessRefused(t *testing.T) {
	routes := maps.Clone(accessRoutes)
	routes["/organizations/org1/members"] = "403"
	routes["/organizations/org1/keys"] = "401"
	routes["/organizations/org1/invitations"] = "403"
	org := fakeOrg(t, newFakeRuntime(t, routes))

	admin := org.GetRoles().Data[0].(*mqlClickhousecloudRole)
	if v := admin.GetMembers(); !errors.Is(v.Error, llx.ErrForbidden) {
		t.Errorf("role.members error = %v, want forbidden", v.Error)
	}
	if v := admin.GetApiKeys(); !errors.Is(v.Error, llx.ErrUnauthenticated) {
		t.Errorf("role.apiKeys error = %v, want unauthenticated", v.Error)
	}
	if v := org.GetInvitations(); !errors.Is(v.Error, llx.ErrForbidden) {
		t.Errorf("invitations error = %v, want forbidden", v.Error)
	}
	if v := org.GetMembers(); v.Error != nil || len(v.Data) != 0 {
		t.Errorf("organization.members = %v (err=%v), want the shipped empty list", v.Data, v.Error)
	}

	routes = maps.Clone(accessRoutes)
	routes["/organizations/org1/roles"] = "403"
	org = fakeOrg(t, newFakeRuntime(t, routes))
	if v := org.GetRoles(); !errors.Is(v.Error, llx.ErrForbidden) {
		t.Errorf("roles error = %v, want forbidden", v.Error)
	}
	jane := org.GetMembers().Data[0].(*mqlClickhousecloudMember)
	if v := jane.GetAssignedRoles(); !errors.Is(v.Error, llx.ErrForbidden) {
		t.Errorf("member.assignedRoles error = %v, want forbidden", v.Error)
	}
}

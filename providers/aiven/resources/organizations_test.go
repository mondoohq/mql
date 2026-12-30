// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aiven/go-client-codegen/handler/applicationuser"
	"github.com/aiven/go-client-codegen/handler/organization"
	"github.com/aiven/go-client-codegen/handler/usergroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: org fixtures from https://api.aiven.io/doc/#tag/Users/operation/OrganizationUserList,
// https://api.aiven.io/doc/#tag/Groups/operation/UserGroupsList,
// https://api.aiven.io/doc/#tag/Permissions/operation/PermissionsGet and
// https://api.aiven.io/doc/#tag/Authentication_Config/operation/OrganizationAuthenticationConfigGet
func orgRoutes() map[string]route {
	return map[string]route{
		"/v1/organizations": {body: `{"organizations":[{"organization_id":"org1","organization_name":"Acme","tier":"business","account_id":"a1"}]}`},
		"/v1/organization/org1/user": {body: `{"users":[
			{"user_id":"u1","is_super_admin":true,"state":"active","join_time":"2025-01-01T00:00:00Z","last_activity_time":"2026-12-01T00:00:00Z",
			 "user_info":{"user_email":"alice@example.com","real_name":"Alice","managed_by_scim":true,"is_application_user":false,"create_time":"2024-01-01T00:00:00Z"}},
			{"user_id":"u2","is_super_admin":false,"state":"active","join_time":"2025-01-01T00:00:00Z","last_activity_time":"2026-12-01T00:00:00Z",
			 "user_info":{"user_email":"bob@example.com","real_name":"Bob","create_time":"2024-01-01T00:00:00Z"}}]}`},
		"/v1/organization/org1/user-groups":             {body: `{"user_groups":[{"user_group_id":"ug1","user_group_name":"admins","member_count":1,"managed_by_scim":false}]}`},
		"/v1/organization/org1/user-groups/ug1/members": {body: `{"members":[{"user_id":"u2","user_info":{"user_email":"bob@example.com"}},{"user_id":"gone"}]}`},
		"/v1/organization/org1/permissions/organization/org1": {body: `{"permissions":[
			{"principal_id":"u1","principal_type":"user","permissions":["admin"],"create_time":"2025-01-01T00:00:00Z","update_time":"2025-01-01T00:00:00Z"},
			{"principal_id":"ug1","principal_type":"user_group","permissions":["read_only","project:services:read"]},
			{"principal_id":"u-unknown","principal_type":"user","permissions":["developer"]}]}`},
		"/v1/organization/org1/config/authentication": {body: `{"password_auth_enabled":true,"saml_enabled":true,"two_factor_required":false,"personal_tokens_enabled":true}`},
	}
}

func testOrganization(t *testing.T, routes map[string]route) (*fakeAPI, *mqlAivenOrganization) {
	api, runtime := newFakeAPI(t, routes)
	orgs, err := (&mqlAiven{MqlRuntime: runtime}).organizations()
	require.NoError(t, err)
	require.Len(t, orgs, 1)
	return api, orgs[0].(*mqlAivenOrganization)
}

func TestOrganizationAuthenticationPolicy(t *testing.T) {
	api, org := testOrganization(t, orgRoutes())

	pw, err := org.passwordAuthEnabled()
	require.NoError(t, err)
	assert.True(t, pw)
	tfa, err := org.twoFactorRequired()
	require.NoError(t, err)
	assert.False(t, tfa)
	// Synthetic: oauth_enabled absent from the response; no live organization
	// showed this. An unset policy field is null, not false.
	_, err = org.oauthEnabled()
	require.NoError(t, err)
	assert.True(t, org.OauthEnabled.IsNull())
	assert.False(t, org.PasswordAuthEnabled.IsNull(), "a field the response sets is not null")

	assert.Equal(t, 1, api.hitCount("/v1/organization/org1/config/authentication"))
}

// Synthetic: the orgRoutes fixture; no live account showed this.
func TestOrganizationPermissionsResolvePrincipals(t *testing.T) {
	api, org := testOrganization(t, orgRoutes())

	perms, err := org.permissions()
	require.NoError(t, err)
	require.Len(t, perms, 3)
	userGrant := perms[0].(*mqlAivenOrganizationPermission)
	groupGrant := perms[1].(*mqlAivenOrganizationPermission)
	orphan := perms[2].(*mqlAivenOrganizationPermission)

	assert.Equal(t, "organization", userGrant.ResourceType.Data)
	assert.Equal(t, []any{"admin"}, userGrant.Permissions.Data)
	u, err := userGrant.user()
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, "alice@example.com", u.Email.Data)
	assert.True(t, u.IsSuperAdmin.Data)
	g, err := userGrant.userGroup()
	require.NoError(t, err)
	assert.Nil(t, g)
	assert.True(t, userGrant.UserGroup.IsNull())

	g, err = groupGrant.userGroup()
	require.NoError(t, err)
	require.NotNil(t, g)
	assert.Equal(t, "admins", g.Name.Data)
	u, err = groupGrant.user()
	require.NoError(t, err)
	assert.Nil(t, u)

	// A grant to a user who is no longer a member resolves to null.
	u, err = orphan.user()
	require.NoError(t, err)
	assert.Nil(t, u)
	assert.True(t, orphan.User.IsNull())

	// Members resolve against the same user list; a member missing from it
	// is skipped.
	members, err := g.members()
	require.NoError(t, err)
	require.Len(t, members, 1)
	assert.Equal(t, "bob@example.com", members[0].(*mqlAivenOrganizationUser).Email.Data)

	assert.Equal(t, 1, api.hitCount("/v1/organization/org1/user"))
	assert.Equal(t, 1, api.hitCount("/v1/organization/org1/user-groups"))
}

func TestOrganizationRefusalIsForbidden(t *testing.T) {
	routes := orgRoutes()
	// Synthetic: a token without organization:users:read, per
	// https://api.aiven.io/doc/#section/Responses/Failed-responses
	routes["/v1/organization/org1/user"] = route{status: 403, body: `{"message":"Forbidden","errors":[{"message":"Forbidden","status":403}]}`}
	_, org := testOrganization(t, routes)

	_, err := org.users()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	var lerr *llx.Error
	require.ErrorAs(t, err, &lerr)
	assert.Equal(t, []string{"organization:users:read"}, lerr.Permissions)
}

func TestAppTokenArgs(t *testing.T) {
	// Synthetic: from https://api.aiven.io/doc/#tag/Application_Users/operation/ApplicationUserAccessTokensList
	var tokens []applicationuser.TokenOut
	require.NoError(t, json.Unmarshal([]byte(`[
		{"token_prefix":"abc","create_time":"2026-01-01T00:00:00Z","created_manually":true,"currently_active":false,
		 "expiry_time":"2027-01-01T00:00:00Z","max_age_seconds":31536000,"extend_when_used":false,
		 "ip_allowlist":["10.0.0.0/8"],"scopes":["projects:read"],"last_used_time":"2026-12-01T00:00:00Z","last_ip":"10.0.0.1"},
		{"token_prefix":"","create_time":"2026-01-01T00:00:00Z","created_manually":true},
		{"token_prefix":"","create_time":"2026-01-01T00:00:00Z","created_manually":true}]`), &tokens))

	a := appTokenArgs("org1/u1", 0, &tokens[0])
	assert.Equal(t, "org1/u1/abc", a["__id"].Value)
	assert.Equal(t, int64(31536000), a["maxAgeSeconds"].Value)
	assert.Equal(t, []any{"projects:read"}, a["scopes"].Value)
	assert.NotNil(t, a["expiresAt"].Value)
	_, hasPrefix := a["tokenPrefix"]
	assert.False(t, hasPrefix, "the token prefix is not exposed")

	// A token that never expires and was never used reports null, not zero.
	b := appTokenArgs("org1/u1", 1, &tokens[1])
	assert.Nil(t, b["expiresAt"].Value)
	assert.Nil(t, b["lastUsedAt"].Value)
	assert.Nil(t, b["maxAgeSeconds"].Value)
	assert.Nil(t, b["extendWhenUsed"].Value)
	assert.Equal(t, []any{}, b["scopes"].Value)

	// Tokens without a prefix still get distinct IDs.
	c := appTokenArgs("org1/u1", 2, &tokens[2])
	assert.NotEqual(t, b["__id"].Value, c["__id"].Value)
}

// Synthetic: a project permissions route shaped after PermissionsGet; no live
// account showed this.
func TestProjectPermissionsUseProjectResourceType(t *testing.T) {
	routes := orgRoutes()
	routes["/v1/project"] = route{body: `{"projects":[{"project_name":"prod","organization_id":"org1"}]}`}
	routes["/v1/organization/org1/permissions/project/prod"] = route{body: `{"permissions":[{"principal_id":"u1","principal_type":"user","permissions":["admin"]}]}`}
	api, runtime := newFakeAPI(t, routes)

	p, err := projectByName(runtime, "prod")
	require.NoError(t, err)
	perms, err := p.permissions()
	require.NoError(t, err)
	require.Len(t, perms, 1)
	grant := perms[0].(*mqlAivenOrganizationPermission)
	assert.Equal(t, string(organization.ResourceTypeProject), grant.ResourceType.Data)
	assert.Equal(t, "prod", grant.ResourceId.Data)
	// The same principal holds an organization grant too; the two are distinct.
	assert.Equal(t, "org1/project/prod/user/u1", grant.__id)
	assert.Equal(t, 1, api.hitCount("/v1/organization/org1/permissions/project/prod"))
}

// Synthetic: two organizations sharing a name, from
// https://api.aiven.io/doc/#tag/Organizations/operation/UserOrganizationsList;
// no live account showed this.
func TestInitAivenOrganization(t *testing.T) {
	_, runtime := newFakeAPI(t, map[string]route{
		"/v1/organizations": {body: `{"organizations":[
			{"organization_id":"org1","organization_name":"Acme"},
			{"organization_id":"org2","organization_name":"Twin"},
			{"organization_id":"org3","organization_name":"Twin"}]}`},
	})

	_, res, err := initAivenOrganization(runtime, map[string]*llx.RawData{"name": llx.StringData("Acme")})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "org1", res.(*mqlAivenOrganization).Id.Data)

	_, res, err = initAivenOrganization(runtime, map[string]*llx.RawData{"id": llx.StringData("org3")})
	require.NoError(t, err)
	assert.Equal(t, "Twin", res.(*mqlAivenOrganization).Name.Data)

	_, res, err = initAivenOrganization(runtime, map[string]*llx.RawData{"name": llx.StringData("Twin")})
	require.Error(t, err, "a shared name is ambiguous, not the first match")
	assert.Nil(t, res)

	_, res, err = initAivenOrganization(runtime, map[string]*llx.RawData{"id": llx.StringData("org1"), "name": llx.StringData("Twin")})
	require.Error(t, err, "every argument must match")
	assert.Nil(t, res)

	_, _, err = initAivenOrganization(runtime, map[string]*llx.RawData{})
	require.Error(t, err)
}

// Synthetic: grants on an organization, a project and an organization unit
// the token cannot see, per
// https://api.aiven.io/doc/#tag/Permissions/operation/PermissionsGet; no live
// account showed this.
func TestPermissionResourceAccessors(t *testing.T) {
	_, runtime := newFakeAPI(t, map[string]route{
		"/v1/organizations": {body: `{"organizations":[{"organization_id":"org1","organization_name":"Acme"}]}`},
		"/v1/project":       {body: `{"projects":[{"project_name":"prod","organization_id":"org1"}]}`},
	})
	perm := func(resourceType, resourceID string) *mqlAivenOrganizationPermission {
		perms, err := newPermissions(runtime, "org1", resourceType, resourceID,
			[]organization.PermissionOut{{PrincipalId: "u1", PrincipalType: organization.PrincipalTypeUser}})
		require.NoError(t, err)
		return perms[0].(*mqlAivenOrganizationPermission)
	}

	onOrg := perm("organization", "org1")
	o, err := onOrg.organization()
	require.NoError(t, err)
	require.NotNil(t, o)
	assert.Equal(t, "Acme", o.Name.Data)
	p, err := onOrg.project()
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.True(t, onOrg.Project.IsNull())

	onProject := perm("project", "prod")
	p, err = onProject.project()
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, "prod", p.Name.Data)
	o, err = onProject.organization()
	require.NoError(t, err)
	assert.Nil(t, o)
	assert.True(t, onProject.Organization.IsNull())

	onUnit := perm("organization_unit", "unit-unknown")
	o, err = onUnit.organization()
	require.NoError(t, err)
	assert.Nil(t, o)
	assert.True(t, onUnit.Organization.IsNull())
}

// Synthetic: orgRoutes with a second group, two projects (one refusing its
// grants) and grants naming u2 directly and through a group; no live account
// showed this.
func TestOrganizationUserGroupsAndPermissions(t *testing.T) {
	routes := orgRoutes()
	routes["/v1/organization/org1/user-groups"] = route{body: `{"user_groups":[
		{"user_group_id":"ug1","user_group_name":"admins"},
		{"user_group_id":"ug2","user_group_name":"readers"},
		{"user_group_id":"ug3","user_group_name":"empty"}]}`}
	routes["/v1/organization/org1/user-groups/ug2/members"] = route{body: `{"members":[{"user_id":"u2"},{"user_id":"u1"},{"user_id":"u2"}]}`}
	routes["/v1/organization/org1/user-groups/ug3/members"] = route{body: `{"members":[]}`}
	routes["/v1/project"] = route{body: `{"projects":[
		{"project_name":"prod","organization_id":"org1"},
		{"project_name":"secret","organization_id":"org1"},
		{"project_name":"other-org","organization_id":"org2"}]}`}
	routes["/v1/organization/org1/permissions/project/prod"] = route{body: `{"permissions":[
		{"principal_id":"u2","principal_type":"user","permissions":["developer"]},
		{"principal_id":"ug2","principal_type":"user_group","permissions":["read_only"]}]}`}
	routes["/v1/organization/org1/permissions/project/secret"] = route{status: 403, body: `{"message":"Forbidden","errors":[{"message":"Forbidden","status":403}]}`}
	api, org := testOrganization(t, routes)

	users, err := org.users()
	require.NoError(t, err)
	alice := users[0].(*mqlAivenOrganizationUser)
	bob := users[1].(*mqlAivenOrganizationUser)

	groupNames := func(u *mqlAivenOrganizationUser) []string {
		groups, err := u.groups()
		require.NoError(t, err)
		names := []string{}
		for _, g := range groups {
			names = append(names, g.(*mqlAivenOrganizationUserGroup).Name.Data)
		}
		return names
	}
	assert.Equal(t, []string{"readers"}, groupNames(alice))
	assert.Equal(t, []string{"admins", "readers"}, groupNames(bob), "listed twice in one group still counts once")
	assert.Equal(t, 1, api.hitCount("/v1/organization/org1/user-groups/ug2/members"), "membership is read once for all users")

	// Group members reuse the cached member list.
	g, err := userGroupByID(org.MqlRuntime, "org1", "ug2")
	require.NoError(t, err)
	members, err := g.members()
	require.NoError(t, err)
	require.Len(t, members, 2, "listed twice in one group is one member")
	assert.Equal(t, "u2", members[0].(*mqlAivenOrganizationUser).Id.Data)
	assert.Equal(t, "u1", members[1].(*mqlAivenOrganizationUser).Id.Data)
	assert.Equal(t, 1, api.hitCount("/v1/organization/org1/user-groups/ug2/members"))

	perms, err := bob.permissions()
	require.NoError(t, err, "a project refusing its grants is skipped, not fatal")
	require.Len(t, perms, 1, "only grants naming the user directly")
	p := perms[0].(*mqlAivenOrganizationPermission)
	assert.Equal(t, "project", p.ResourceType.Data)
	assert.Equal(t, "prod", p.ResourceId.Data)
	assert.Equal(t, []any{"developer"}, p.Permissions.Data)

	perms, err = alice.permissions()
	require.NoError(t, err)
	require.Len(t, perms, 1)
	assert.Equal(t, "organization", perms[0].(*mqlAivenOrganizationPermission).ResourceType.Data)
}

// Synthetic: per-group member lists; no live account showed this.
// Synthetic: every project refuses its grants; no live account showed this.
func TestOrganizationUserPermissionsAllProjectsRefused(t *testing.T) {
	refused := route{status: 403, body: `{"message":"Forbidden","errors":[{"message":"Forbidden","status":403}]}`}
	routes := orgRoutes()
	routes["/v1/project"] = route{body: `{"projects":[
		{"project_name":"prod","organization_id":"org1"},
		{"project_name":"secret","organization_id":"org1"}]}`}
	routes["/v1/organization/org1/permissions/project/prod"] = refused
	routes["/v1/organization/org1/permissions/project/secret"] = refused
	_, org := testOrganization(t, routes)
	users, err := org.users()
	require.NoError(t, err)

	_, err = users[0].(*mqlAivenOrganizationUser).permissions()
	assert.ErrorIs(t, err, llx.ErrForbidden, "the organization's grants alone are not the complete list")
}

func TestIndexMembership(t *testing.T) {
	groups := []usergroup.UserGroupOut{{UserGroupId: "g1"}, {UserGroupId: "g2"}}
	members := [][]usergroup.MemberOut{
		{{UserId: "u1"}, {UserId: "u2"}, {UserId: "u1"}},
		{{UserId: "u2"}},
	}
	byUser := indexMembership(groups, members)
	assert.Equal(t, []string{"g1"}, byUser["u1"])
	assert.Equal(t, []string{"g1", "g2"}, byUser["u2"])
	assert.Empty(t, byUser["u3"])
}

// Synthetic: grants to users and groups; no live account showed this.
func TestUserGrants(t *testing.T) {
	perms := []organization.PermissionOut{
		{PrincipalType: organization.PrincipalTypeUser, PrincipalId: "u1"},
		{PrincipalType: organization.PrincipalTypeUserGroup, PrincipalId: "u1"},
		{PrincipalType: organization.PrincipalTypeUser, PrincipalId: "u2"},
	}
	got := userGrants(perms, "u1")
	require.Len(t, got, 1)
	assert.Equal(t, organization.PrincipalTypeUser, got[0].PrincipalType)
	assert.Empty(t, userGrants(perms, "u3"))
}

// Synthetic: two pages of events from https://api.aiven.io/doc/#tag/Organizations/operation/OrganizationEventLogsGet;
// no live organization was checked.
func TestOrganizationAuditLog(t *testing.T) {
	routes := orgRoutes()
	var requests []string
	routes["/v1/organization/org1/event-logs"] = route{answer: func(body string) string {
		requests = append(requests, body)
		if strings.Contains(body, `"cursor":"c2"`) {
			return `{"events":[{"log_entry_id":"e2","event_type":"organization_update","summary":"Updated","create_time":"2026-12-01T10:00:00Z","actor":"former@example.com","actor_user_id":"gone"}]}`
		}
		return `{"events":[{"log_entry_id":"e1","event_type":"user_add","summary":"Added bob","create_time":"2026-12-02T10:00:00Z","actor":"alice@example.com","actor_user_id":"u1","billing_group_id":"bg1","metadata":{"role":"admin"}}],"next":"c2"}`
	}}
	routes["/v1/project"] = route{body: `{"projects":[{"project_name":"prod","billing_group_id":"bg1","billing_group_name":"Main"}]}`}
	_, org := testOrganization(t, routes)

	log, err := org.auditLog()
	require.NoError(t, err)
	require.Len(t, log, 2)
	require.Len(t, requests, 2)
	assert.Contains(t, requests[0], `"order_by":"create_time:desc"`)
	assert.NotContains(t, requests[1], "order_by", "the API refuses a cursor next to a sort order")

	first := log[0].(*mqlAivenOrganizationAuditLogEntry)
	assert.Equal(t, "user_add", first.EventType.Data)
	assert.Equal(t, map[string]any{"role": "admin"}, first.Metadata.Data)
	assert.True(t, first.ProjectId.IsNull())
	actor, err := first.actor()
	require.NoError(t, err)
	require.NotNil(t, actor)
	assert.Equal(t, "alice@example.com", actor.Email.Data)
	bg, err := first.billingGroup()
	require.NoError(t, err)
	require.NotNil(t, bg)
	assert.Equal(t, "Main", bg.Name.Data)

	second := log[1].(*mqlAivenOrganizationAuditLogEntry)
	actor, err = second.actor()
	require.NoError(t, err)
	assert.Nil(t, actor)
	assert.True(t, second.Actor.IsNull())
	assert.Equal(t, "former@example.com", second.ActorName.Data)
	bg, err = second.billingGroup()
	require.NoError(t, err)
	assert.Nil(t, bg)
	assert.True(t, second.BillingGroup.IsNull())
}

// Synthetic: a server that keeps answering with the same cursor; no target showed this.
func TestOrganizationAuditLogStuckCursor(t *testing.T) {
	routes := orgRoutes()
	routes["/v1/organization/org1/event-logs"] = route{body: `{"events":[],"next":"same"}`}
	_, org := testOrganization(t, routes)
	_, err := org.auditLog()
	assert.ErrorContains(t, err, "same page cursor twice")
}

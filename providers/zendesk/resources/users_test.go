// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: attributes from the Users reference,
// https://developer.zendesk.com/api-reference/ticketing/users/users/
// (names from its List Users example); ids and values are illustrative.
const teamMembersJSON = `{
  "users": [
    {
      "id": 223443, "name": "Johnny Agent", "email": "johnny@example.com",
      "role": "agent", "role_type": 0, "custom_role_id": 9,
      "active": true, "verified": true, "suspended": false,
      "two_factor_auth_enabled": false, "restricted_agent": true,
      "moderator": false, "only_private_comments": false,
      "ticket_restriction": "groups", "shared": false, "shared_agent": false,
      "chat_only": false, "last_login_at": "2024-03-01T10:00:00Z",
      "created_at": "2009-07-20T22:55:29Z", "updated_at": "2011-05-05T10:38:52Z",
      "time_zone": "Copenhagen", "locale": "en-US", "external_id": null,
      "tags": ["tier2"], "organization_id": 57542, "default_group_id": 50
    },
    {
      "id": 8678530, "name": "James A. Rosen", "email": "james@example.com",
      "role": "admin", "role_type": 4, "custom_role_id": null,
      "active": true, "verified": true, "suspended": false,
      "two_factor_auth_enabled": true, "restricted_agent": false,
      "ticket_restriction": null, "last_login_at": null,
      "tags": [], "organization_id": null, "default_group_id": null
    }
  ],
  "meta": {"has_more": false, "after_cursor": "x", "before_cursor": "y"},
  "links": {"next": null, "prev": null}
}`

// Synthetic: from the Groups reference,
// https://developer.zendesk.com/api-reference/ticketing/groups/groups/
const groupsJSON = `{
  "groups": [
    {"id": 50, "name": "Tier 2", "description": "Escalations", "default": false, "deleted": false, "is_public": false,
     "created_at": "2009-07-20T22:55:29Z", "updated_at": "2011-05-05T10:38:52Z"},
    {"id": 51, "name": "Support", "description": "", "default": true, "deleted": false, "is_public": true,
     "created_at": "2009-07-20T22:55:29Z", "updated_at": "2011-05-05T10:38:52Z"}
  ],
  "meta": {"has_more": false}
}`

// Synthetic: from the Group Memberships reference,
// https://developer.zendesk.com/api-reference/ticketing/groups/group_memberships/
const groupMembershipsJSON = `{
  "group_memberships": [
    {"id": 4, "user_id": 223443, "group_id": 50, "default": true, "created_at": "2009-05-13T00:07:08Z", "updated_at": "2011-07-22T00:11:12Z"},
    {"id": 49, "user_id": 223443, "group_id": 51, "default": false, "created_at": "2012-03-13T22:01:32Z", "updated_at": "2012-03-13T22:01:32Z"},
    {"id": 50, "user_id": 8678530, "group_id": 51, "default": true, "created_at": "2012-03-13T22:01:32Z", "updated_at": "2012-03-13T22:01:32Z"},
    {"id": 51, "user_id": 777, "group_id": 51, "default": false, "created_at": "2012-03-13T22:01:32Z", "updated_at": "2012-03-13T22:01:32Z"}
  ],
  "meta": {"has_more": false}
}`

// Synthetic: from the Custom Roles reference,
// https://developer.zendesk.com/api-reference/ticketing/account-configuration/custom_roles/
const customRolesJSON = `{
  "custom_roles": [
    {
      "id": 9, "name": "Tier 2 agent", "description": "Escalation agents", "role_type": 0,
      "team_member_count": 1, "created_at": "2012-02-20T22:55:29Z", "updated_at": "2012-02-20T22:55:29Z",
      "configuration": {
        "ticket_access": "within-groups", "ticket_deletion": false, "ticket_redaction": true,
        "view_deleted_tickets": false, "end_user_profile_access": "readonly",
        "manage_roles": "none", "manage_team_members": "readonly", "view_audit_logs": false,
        "manage_business_rules": true, "manage_group_memberships": false,
        "explore_access": "readonly"
      }
    }
  ]
}`

// Synthetic: from the Show Many Organizations example shape in
// https://developer.zendesk.com/api-reference/ticketing/organizations/organizations/
const organizationJSON = `{
  "organizations": [{
    "id": 57542, "name": "Acme Corp", "external_id": "ext-1",
    "domain_names": ["acme.example", "acme.test"], "shared_tickets": true, "shared_comments": false,
    "ticket_restriction": "organization", "group_id": null, "tags": ["vip"],
    "created_at": "2009-07-20T22:55:29Z", "updated_at": "2011-05-05T10:38:52Z"
  }]
}`

func userRoutes() map[string]string {
	return map[string]string{
		"/api/v2/users":                   teamMembersJSON,
		"/api/v2/groups":                  groupsJSON,
		"/api/v2/group_memberships":       groupMembershipsJSON,
		"/api/v2/custom_roles":            customRolesJSON,
		"/api/v2/organizations/show_many": organizationJSON,
		// User 777 (a group member who is not a team member) no longer exists.
		"/api/v2/users/show_many": `{"users":[]}`,
	}
}

// Synthetic: the userRoutes fixtures.
func TestTeamMembers(t *testing.T) {
	runtime, api := newTestRuntime(t, userRoutes())
	list := testRoot(t, runtime).GetTeamMembers()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	req := api.last("/api/v2/users")
	require.NotNil(t, req)
	assert.Equal(t, []string{"agent", "admin"}, req.URL.Query()["role[]"], "end users are not listed")

	johnny := list.Data[0].(*mqlZendeskUser)
	assert.Equal(t, "Johnny Agent", johnny.Name.Data)
	assert.Equal(t, "agent", johnny.Role.Data)
	assert.Equal(t, "custom_agent", johnny.RoleType.Data)
	assert.True(t, johnny.RestrictedAgent.Data)
	assert.False(t, johnny.TwoFactorEnabled.Data)
	assert.Equal(t, "groups", johnny.TicketRestriction.Data)
	require.NotNil(t, johnny.LastLoginAt.Data)
	assert.True(t, johnny.ExternalId.IsNull())

	james := list.Data[1].(*mqlZendeskUser)
	assert.True(t, james.TwoFactorEnabled.Data)
	assert.True(t, james.LastLoginAt.IsNull(), "never signed in reads null")
	assert.True(t, james.TicketRestriction.IsNull())
	assert.True(t, james.Moderator.IsNull(), "absent reads null, not false")
}

// Synthetic: the userRoutes fixtures.
func TestUserReferences(t *testing.T) {
	runtime, api := newTestRuntime(t, userRoutes())
	list := testRoot(t, runtime).GetTeamMembers()
	require.NoError(t, list.Error)
	johnny := list.Data[0].(*mqlZendeskUser)
	james := list.Data[1].(*mqlZendeskUser)

	role := johnny.GetCustomRole()
	require.NoError(t, role.Error)
	require.NotNil(t, role.Data)
	assert.Equal(t, "Tier 2 agent", role.Data.Name.Data)

	jr := james.GetCustomRole()
	require.NoError(t, jr.Error)
	assert.Nil(t, jr.Data)
	assert.True(t, james.CustomRole.IsNull())

	dg := johnny.GetDefaultGroup()
	require.NoError(t, dg.Error)
	require.NotNil(t, dg.Data)
	assert.Equal(t, "Tier 2", dg.Data.Name.Data)
	assert.True(t, james.GetDefaultGroup().IsNull())

	groups := johnny.GetGroups()
	require.NoError(t, groups.Error)
	names := []string{}
	for _, g := range groups.Data {
		names = append(names, g.(*mqlZendeskGroup).Name.Data)
	}
	assert.Equal(t, []string{"Tier 2", "Support"}, names)

	org := johnny.GetOrganization()
	require.NoError(t, org.Error)
	require.NotNil(t, org.Data)
	assert.Equal(t, "Acme Corp", org.Data.Name.Data)
	assert.Equal(t, []any{"acme.example", "acme.test"}, org.Data.DomainNames.Data)
	assert.True(t, org.Data.SharedTickets.Data)
	assert.True(t, org.Data.GetGroup().IsNull())
	assert.True(t, james.GetOrganization().IsNull())

	// The organization is fetched once, not per lookup.
	_, err := organizationByID(runtime, 57542)
	require.NoError(t, err)
	assert.Equal(t, 1, api.count("/api/v2/organizations/show_many"))
	assert.Equal(t, "57542", api.last("/api/v2/organizations/show_many").URL.Query().Get("ids"))
	assert.Equal(t, 0, api.count("/api/v2/organizations"), "one organization does not list them all")
}

// Synthetic: the userRoutes fixtures.
func TestGroupMembers(t *testing.T) {
	runtime, api := newTestRuntime(t, userRoutes())
	groups := testRoot(t, runtime).GetGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 2)

	tier2 := groups.Data[0].(*mqlZendeskGroup)
	assert.False(t, tier2.Public.Data)
	support := groups.Data[1].(*mqlZendeskGroup)
	assert.True(t, support.IsDefault.Data)

	members := support.GetMembers()
	require.NoError(t, members.Error)
	ids := []int64{}
	for _, m := range members.Data {
		ids = append(ids, m.(*mqlZendeskUser).Id.Data)
	}
	// Member 777 is not a team member and no longer exists: it is skipped.
	assert.Equal(t, []int64{223443, 8678530}, ids)
	assert.Equal(t, 1, api.count("/api/v2/users/show_many"))
	assert.Equal(t, "777", api.last("/api/v2/users/show_many").URL.Query().Get("ids"))
	assert.Equal(t, 1, api.count("/api/v2/group_memberships"))

	// The missing user is remembered, not fetched again.
	u, err := userByID(runtime, 777)
	require.NoError(t, err)
	assert.Nil(t, u)
	assert.Equal(t, 1, api.count("/api/v2/users/show_many"))
}

// Synthetic: the userRoutes fixtures.
func TestGroupMembershipReferences(t *testing.T) {
	runtime, _ := newTestRuntime(t, userRoutes())
	list := testRoot(t, runtime).GetGroupMemberships()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 4)

	m := list.Data[0].(*mqlZendeskGroupMembership)
	assert.True(t, m.IsDefault.Data)
	u := m.GetUser()
	require.NoError(t, u.Error)
	assert.Equal(t, "Johnny Agent", u.Data.Name.Data)
	g := m.GetGroup()
	require.NoError(t, g.Error)
	assert.Equal(t, "Tier 2", g.Data.Name.Data)

	gone := list.Data[3].(*mqlZendeskGroupMembership)
	assert.True(t, gone.GetUser().IsNull())
}

// Synthetic: the customRolesJSON fixture.
func TestCustomRoles(t *testing.T) {
	runtime, _ := newTestRuntime(t, userRoutes())
	list := testRoot(t, runtime).GetCustomRoles()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)

	role := list.Data[0].(*mqlZendeskCustomRole)
	assert.Equal(t, "within-groups", role.TicketAccess.Data)
	assert.False(t, role.TicketDeletion.Data)
	assert.True(t, role.TicketRedaction.Data)
	assert.Equal(t, "readonly", role.EndUserProfileAccess.Data)
	assert.Equal(t, "none", role.ManageRoles.Data)
	assert.Equal(t, "readonly", role.ManageTeamMembers.Data)
	assert.True(t, role.ManageBusinessRules.Data)
	assert.Equal(t, int64(1), role.TeamMemberCount.Data)
	cfg := role.Configuration.Data.(map[string]any)
	assert.Equal(t, "readonly", cfg["explore_access"])

	users := role.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 1)
	assert.Equal(t, int64(223443), users.Data[0].(*mqlZendeskUser).Id.Data)
}

// Synthetic: a role whose configuration leaves out a permission; no target
// showed this.
func TestConfigHelpersAbsent(t *testing.T) {
	cfg := map[string]any{"ticket_deletion": "yes", "ticket_access": true}
	assert.Nil(t, configBool(cfg, "ticket_deletion"), "wrong type reads null")
	assert.Nil(t, configString(cfg, "ticket_access"))
	assert.Nil(t, configBool(nil, "x"))
}

// Synthetic: the Organizations list example shape (offset pagination with
// next_page) from https://developer.zendesk.com/api-reference/ticketing/organizations/organizations/
func TestOrganizationsList(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"/api/v2/organizations": `{"count":2,"next_page":null,"previous_page":null,"organizations":[
			{"id":1,"name":"One","domain_names":[],"shared_tickets":false,"shared_comments":false,"group_id":51,"tags":[]},
			{"id":2,"name":"Two","domain_names":["two.example"],"shared_tickets":true,"shared_comments":true,"tags":["x"]}]}`,
		"/api/v2/groups": groupsJSON,
	})
	list := testRoot(t, runtime).GetOrganizations()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	one := list.Data[0].(*mqlZendeskOrganization)
	g := one.GetGroup()
	require.NoError(t, g.Error)
	assert.Equal(t, "Support", g.Data.Name.Data)

	// Once listed, a lookup resolves from the list.
	o, err := organizationByID(runtime, 2)
	require.NoError(t, err)
	assert.Same(t, list.Data[1], o)
}

// Synthetic: three group members who are not team members; one lookup
// fetches all of them in a single show_many call.
func TestUserByIDBatchesShowMany(t *testing.T) {
	routes := userRoutes()
	routes["/api/v2/group_memberships"] = `{"group_memberships": [
	  {"id": 1, "user_id": 901, "group_id": 51},
	  {"id": 2, "user_id": 902, "group_id": 51},
	  {"id": 3, "user_id": 903, "group_id": 51},
	  {"id": 4, "user_id": 223443, "group_id": 51}
	], "meta": {"has_more": false}}`
	routes["/api/v2/users/show_many"] = `{"users": [
	  {"id": 901, "name": "End User One", "role": "end-user"},
	  {"id": 902, "name": "End User Two", "role": "end-user"}
	]}`
	runtime, api := newTestRuntime(t, routes)
	require.NoError(t, testRoot(t, runtime).GetGroupMemberships().Error)

	u, err := userByID(runtime, 902)
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, "End User Two", u.Name.Data)
	assert.Equal(t, "902,901,903", api.last("/api/v2/users/show_many").URL.Query().Get("ids"),
		"the wanted id first, then the other referenced non-members; team member 223443 is left out")

	u, err = userByID(runtime, 901)
	require.NoError(t, err)
	assert.Equal(t, "End User One", u.Name.Data)
	u, err = userByID(runtime, 903)
	require.NoError(t, err)
	assert.Nil(t, u, "an id show_many did not return reads null")
	assert.Equal(t, 1, api.count("/api/v2/users/show_many"))
}

// Synthetic: more candidates than one show_many call takes.
func TestPendingIDsCapsTheBatch(t *testing.T) {
	runtime, _ := newTestRuntime(t, nil)
	root := testRoot(t, runtime)
	root.notFound = map[string]bool{"user/5": true}
	candidates := []int64{}
	for i := int64(1); i <= 250; i++ {
		candidates = append(candidates, i, i) // duplicates are dropped
	}
	batch := pendingIDs(root, 1000, "user/", candidates)
	require.Len(t, batch, showManyBatch)
	assert.Equal(t, int64(1000), batch[0])
	assert.NotContains(t, batch, int64(5), "known-missing ids are not asked again")
	assert.Equal(t, int64(4), batch[4])
	assert.Equal(t, int64(6), batch[5])
}

// Synthetic: group memberships grouped by user and by group keep list order.
func TestMembershipIndex(t *testing.T) {
	runtime, _ := newTestRuntime(t, userRoutes())
	byUser, byGroup, err := membershipIndex(runtime)
	require.NoError(t, err)
	ids := func(ms []*mqlZendeskGroupMembership) []int64 {
		out := []int64{}
		for _, m := range ms {
			out = append(out, m.Id.Data)
		}
		return out
	}
	assert.Equal(t, []int64{4, 49}, ids(byUser[223443]))
	assert.Equal(t, []int64{49, 50, 51}, ids(byGroup[51]))
	assert.Empty(t, byGroup[999])
}

// Synthetic: every documented role type, an unknown one and an absent one.
func TestRoleTypeName(t *testing.T) {
	rt := func(n int64) *int64 { return &n }
	want := []string{"custom_agent", "light_agent", "chat_agent", "contributor", "admin", "billing_admin"}
	for i, name := range want {
		assert.Equal(t, name, *roleTypeName(rt(int64(i))))
	}
	assert.Equal(t, "8", *roleTypeName(rt(8)))
	assert.Nil(t, roleTypeName(nil))
}

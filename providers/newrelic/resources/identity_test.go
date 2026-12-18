// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/newrelic/newrelic-client-go/v2/pkg/usermanagement"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: account list shape from the accounts query; no live account
// showed this.
func TestInitNewrelicAccount(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{"accounts": accountsRoute(1234567)})

	t.Run("name alone is not a complete account", func(t *testing.T) {
		_, res, err := initNewrelicAccount(runtime, map[string]*llx.RawData{"name": llx.StringData("Example")})
		require.Error(t, err, "a name without an id must not build a blank account")
		assert.Nil(t, res)
	})

	t.Run("id resolves against the account list", func(t *testing.T) {
		_, res, err := initNewrelicAccount(runtime, map[string]*llx.RawData{"id": llx.IntData(1234567)})
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, "Example", res.(*mqlNewrelicAccount).Name.Data)
	})

	t.Run("unknown id is not found", func(t *testing.T) {
		_, res, err := initNewrelicAccount(runtime, map[string]*llx.RawData{"id": llx.IntData(7)})
		require.Error(t, err)
		assert.Nil(t, res)
	})

	t.Run("complete args take the fast path", func(t *testing.T) {
		args := map[string]*llx.RawData{
			"__id": llx.StringData("account/7"),
			"id":   llx.IntData(7),
			"name": llx.StringData("Other"),
		}
		got, res, err := initNewrelicAccount(runtime, args)
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, args, got)
	})
}

// A cache key that misses an identity dimension makes the second record return
// the first one's data, which reports fewer records than exist and attributes
// the survivor's values to all of them.
// Synthetic: grants differing in one dimension at a time; no live account
// showed this.
func TestAccessGrantIDCarriesEveryDimension(t *testing.T) {
	admin := apiGrantedRole{ID: "1", Name: "admin", RoleId: 99999, AccountID: 1234567}
	groupA := apiGroup{ID: "gA"}
	groupB := apiGroup{ID: "gB"}

	assert.NotEqual(t, accessGrantID(groupA, admin), accessGrantID(groupB, admin),
		"the same role granted to two groups is two grants")

	otherAccount := admin
	otherAccount.AccountID = 7654321
	assert.NotEqual(t, accessGrantID(groupA, admin), accessGrantID(groupA, otherAccount),
		"the same role granted over two accounts is two grants")

	otherRole := admin
	otherRole.RoleId = 88888
	assert.NotEqual(t, accessGrantID(groupA, admin), accessGrantID(groupA, otherRole),
		"two roles granted to one group are two grants")

	orgWide := apiGrantedRole{ID: "1", Name: "admin", RoleId: 99999, OrganizationId: "org-1"}
	assert.NotEqual(t, accessGrantID(groupA, admin), accessGrantID(groupA, orgWide),
		"an account grant and an organization grant are two grants")
	assert.Contains(t, accessGrantID(groupA, orgWide), "organization/org-1")

	assert.Equal(t, accessGrantID(groupA, admin), accessGrantID(groupA, admin), "the key is stable")
}

// Synthetic: two domains holding a user and a group with the same ID; no live
// account showed this.
func TestUserAndGroupIDsCarryTheDomain(t *testing.T) {
	assert.NotEqual(t,
		userID(apiUser{UserManagementUser: usermanagement.UserManagementUser{ID: "1001"}, domainID: "dom1"}),
		userID(apiUser{UserManagementUser: usermanagement.UserManagementUser{ID: "1001"}, domainID: "dom2"}))
	assert.NotEqual(t,
		groupID(apiGroup{ID: "g1", domainID: "dom1"}),
		groupID(apiGroup{ID: "g1", domainID: "dom2"}))
}

// Synthetic: one domain with two users, following the userManagement query
// shape; no live account showed this.
func TestInitNewrelicUser(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"users {": `{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{"nextCursor":null,"authenticationDomains":[
			{"id":"dom1","name":"Default","users":{"nextCursor":null,"users":[
				{"id":"1001","name":"Ada","email":"ada@example.com","type":{"displayName":"Full platform"}},
				{"id":"1002","name":"Grace","email":"grace@example.com","type":{"displayName":"Basic"}}]}}]}}}}}}`,
	})

	_, res, err := initNewrelicUser(runtime, map[string]*llx.RawData{"email": llx.StringData("grace@example.com")})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "1002", res.(*mqlNewrelicUser).Id.Data)

	_, res, err = initNewrelicUser(runtime, map[string]*llx.RawData{"id": llx.StringData("9999")})
	require.Error(t, err)
	assert.Nil(t, res)
}

// Synthetic: two groups granting one role and a second role granted once; no
// live account showed this.
func TestIndexGrantsByRole(t *testing.T) {
	groups := []apiGroup{
		{ID: "gA", Roles: apiGrantedRolesPage{Roles: []apiGrantedRole{{ID: "1", RoleId: 10}, {ID: "2", RoleId: 20}}}},
		{ID: "gB", Roles: apiGrantedRolesPage{Roles: []apiGrantedRole{{ID: "3", RoleId: 10}}}},
	}
	byRole := indexGrantsByRole(groups)
	require.Len(t, byRole["10"], 2)
	assert.Equal(t, "gA", byRole["10"][0].group.ID)
	assert.Equal(t, "gB", byRole["10"][1].group.ID)
	assert.Equal(t, "3", byRole["10"][1].grant.ID)
	require.Len(t, byRole["20"], 1)
	assert.Empty(t, byRole["30"])
}

// identityRoutes answers the user, group and key queries with one domain, two
// groups and two users. Ada is in both groups (listed twice in one of them, as
// a paged list can repeat a record), Grace only in Readers.
func identityRoutes(accountID int) map[string]string {
	return map[string]string{
		"accounts {": accountsRoute(accountID),
		"userManagement": `{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{"nextCursor":null,"authenticationDomains":[
			{"id":"dom1","name":"Default","users":{"nextCursor":null,"users":[
				{"id":"1001","name":"Ada","email":"ada@example.com","groups":{"groups":[{"id":"gA"},{"id":"gB"},{"id":"gA"}]}},
				{"id":"1002","name":"Grace","email":"grace@example.com","groups":{"groups":[{"id":"gB"}]}}]}}]}}}}}}`,
		"roles { nextCursor": `{"data":{"actor":{"organization":{"authorizationManagement":{"authenticationDomains":{"nextCursor":null,"authenticationDomains":[
			{"id":"dom1","groups":{"nextCursor":null,"groups":[
				{"id":"gA","displayName":"Admins","roles":{"roles":[{"id":"1","name":"admin","roleId":10,"accountId":1234567}]}},
				{"id":"gB","displayName":"Readers","roles":{"roles":[{"id":"2","name":"read_only","roleId":20,"accountId":1234567},{"id":"3","name":"admin","roleId":10,"accountId":1234567}]}}]}}]}}}}}}`,
		"keySearch": `{"data":{"actor":{"apiAccess":{"keySearch":{"nextCursor":null,"keys":[
			{"id":"K1","name":"ada-key","type":"USER","accountId":1234567,"userId":1001},
			{"id":"K2","name":"license","type":"INGEST","ingestType":"LICENSE","accountId":1234567},
			{"id":"K3","name":"ada-key-2","type":"USER","accountId":1234567,"userId":1001}]}}}}}`,
	}
}

func resourceIDs[T any](t *testing.T, list []any, id func(T) string) []string {
	t.Helper()
	out := make([]string, 0, len(list))
	for _, item := range list {
		out = append(out, id(item.(T)))
	}
	return out
}

// Synthetic: membership, grants and keys from identityRoutes; no live account
// showed this.
func TestIdentityReverseEdges(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, identityRoutes(1234567))
	userID := func(u *mqlNewrelicUser) string { return u.Id.Data }
	grantID := func(g *mqlNewrelicAccessGrant) string { return g.Id.Data }

	t.Run("group members are read off the users, without duplicates", func(t *testing.T) {
		members, err := (&mqlNewrelicGroup{MqlRuntime: runtime, Id: plugin.TValue[string]{Data: "gA", State: plugin.StateIsSet}}).members()
		require.NoError(t, err)
		assert.Equal(t, []string{"1001"}, resourceIDs(t, members, userID))

		members, err = (&mqlNewrelicGroup{MqlRuntime: runtime, Id: plugin.TValue[string]{Data: "gB", State: plugin.StateIsSet}}).members()
		require.NoError(t, err)
		assert.Equal(t, []string{"1001", "1002"}, resourceIDs(t, members, userID))
	})

	t.Run("a role lists every grant conferring it", func(t *testing.T) {
		grants, err := (&mqlNewrelicRole{MqlRuntime: runtime, Id: plugin.TValue[string]{Data: "10", State: plugin.StateIsSet}}).accessGrants()
		require.NoError(t, err)
		assert.Equal(t, []string{"1", "3"}, resourceIDs(t, grants, grantID))

		grants, err = (&mqlNewrelicRole{MqlRuntime: runtime, Id: plugin.TValue[string]{Data: "99", State: plugin.StateIsSet}}).accessGrants()
		require.NoError(t, err)
		assert.Empty(t, grants, "a role granted to nobody has no grants")
	})

	t.Run("a user lists the user keys acting as them, never ingest keys", func(t *testing.T) {
		keys, err := (&mqlNewrelicUser{MqlRuntime: runtime, Id: plugin.TValue[string]{Data: "1001", State: plugin.StateIsSet}}).apiKeys()
		require.NoError(t, err)
		assert.Equal(t, []string{"K1", "K3"}, resourceIDs(t, keys, func(k *mqlNewrelicApiKey) string { return k.Id.Data }))

		keys, err = (&mqlNewrelicUser{MqlRuntime: runtime, Id: plugin.TValue[string]{Data: "1002", State: plugin.StateIsSet}}).apiKeys()
		require.NoError(t, err)
		assert.Empty(t, keys)
	})

	t.Run("a user's groups resolve once each", func(t *testing.T) {
		users, err := (&mqlNewrelic{MqlRuntime: runtime}).users()
		require.NoError(t, err)
		ada := users[0].(*mqlNewrelicUser)
		groups, err := ada.groups()
		require.NoError(t, err)
		assert.Equal(t, []string{"gA", "gB"}, resourceIDs(t, groups, func(g *mqlNewrelicGroup) string { return g.Id.Data }))
		assert.Equal(t, "Admins", groups[0].(*mqlNewrelicGroup).Name.Data)
	})
}

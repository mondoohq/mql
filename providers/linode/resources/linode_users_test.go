// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-users
const (
	userRestricted   = `{"username":"example_user","email":"example_user@linode.com","restricted":true,"tfa_enabled":false,"ssh_keys":["home-pc","laptop"],"user_type":"default","last_login":{"login_datetime":"2018-01-01T01:01:01","status":"successful"},"verified_phone_number":"+5555555555"}`
	userUnrestricted = `{"username":"admin","email":"admin@linode.com","restricted":false,"tfa_enabled":true,"ssh_keys":[],"user_type":"default","last_login":null,"password_created":null,"verified_phone_number":null}`
)

// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-user-grants
const userGrants = `{
  "global":{"account_access":"read_only","add_databases":true,"add_domains":true,"add_firewalls":true,"add_images":true,"add_linodes":true,"add_longview":true,"add_nodebalancers":true,"add_stackscripts":true,"add_volumes":true,"add_vpcs":true,"cancel_account":false,"longview_subscription":true},
  "linode":[{"id":123,"label":"example-entity","permissions":"read_only"}],
  "firewall":[{"id":7,"label":"fw","permissions":"read_write"}],
  "domain":[{"id":9,"label":"example.org","permissions":null}],
  "database":[],"image":[],"longview":[],"nodebalancer":[],"stackscript":[],"volume":[],"vpc":[]
}`

// Synthetic: userRestricted, userUnrestricted and userGrants.
func TestUsers(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/account/users":                     page(userRestricted, userUnrestricted),
		"/account/users/example_user/grants": userGrants,
		"/linode/instances":                  page(instanceJSON),
		"/networking/firewalls":              page(`{"id":7,"label":"fw","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[]}`),
	})
	users := r.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)

	restricted := users.Data[0].(*mqlLinodeUser)
	assert.Equal(t, "example_user", restricted.Username.Data)
	assert.True(t, restricted.Restricted.Data)
	assert.False(t, restricted.TwoFactorEnabled.Data)
	assert.Equal(t, []any{"home-pc", "laptop"}, restricted.SshKeys.Data)
	assert.Equal(t, "successful", restricted.LastLoginStatus.Data)
	assert.Equal(t, 2018, restricted.LastLoginAt.Data.Year())
	assert.True(t, restricted.HasVerifiedPhoneNumber.Data)

	admin := users.Data[1].(*mqlLinodeUser)
	assert.True(t, admin.TwoFactorEnabled.Data)
	assert.True(t, admin.LastLoginAt.IsNull(), "a user who never logged in has a null last login")
	assert.True(t, admin.PasswordCreatedAt.IsNull())
	assert.False(t, admin.HasVerifiedPhoneNumber.Data)

	t.Run("restricted user grants", func(t *testing.T) {
		global := restricted.GetGlobalGrants()
		require.NoError(t, global.Error)
		g := global.Data.(map[string]any)
		assert.Equal(t, "read_only", g["account_access"])
		assert.Equal(t, true, g["add_linodes"])
		assert.Equal(t, false, g["cancel_account"])

		grants := restricted.GetGrants()
		require.NoError(t, grants.Error)
		// The domain grant gives no access (null permissions) and is left
		// out. Fixed type order of the rest: firewall, linode.
		require.Len(t, grants.Data, 2)

		fw := grants.Data[0].(*mqlLinodeUserGrant)
		assert.Equal(t, "read_write", fw.Permissions.Data)
		fwRef := fw.GetFirewall()
		require.NoError(t, fwRef.Error)
		require.NotNil(t, fwRef.Data)
		assert.Equal(t, int64(7), fwRef.Data.Id.Data)
		assert.True(t, fw.GetInstance().IsNull(), "a firewall grant has no instance")

		lin := grants.Data[1].(*mqlLinodeUserGrant)
		assert.Equal(t, int64(123), lin.EntityId.Data)
		inst := lin.GetInstance()
		require.NoError(t, inst.Error)
		require.NotNil(t, inst.Data)
		assert.Equal(t, int64(123), inst.Data.Id.Data)

		// globalGrants and grants share one fetch.
		assert.Equal(t, 1, calls.get("/account/users/example_user/grants"))
	})

	t.Run("unrestricted user has no grants and makes no call", func(t *testing.T) {
		assert.True(t, admin.GetGlobalGrants().IsNull())
		grants := admin.GetGrants()
		require.NoError(t, grants.Error)
		assert.Empty(t, grants.Data)
		assert.Equal(t, 0, calls.get("/account/users/admin/grants"))
	})
}

// Synthetic: a restricted user with a grant on a database and on two VPCs,
// one of which the VPC list does not hold; no target showed this.
func TestUserGrantDatabaseAndVpc(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/account/users": page(userRestricted),
		"/account/users/example_user/grants": `{"global":{},
			"database":[{"id":126,"label":"closed","permissions":"read_only"}],
			"vpc":[{"id":112,"label":"empty-vpc","permissions":"read_write"},{"id":555,"label":"gone","permissions":"read_only"}]}`,
		"/databases/instances": page(databaseClosed),
		"/vpcs":                page(vpcList),
	})
	users := r.GetUsers()
	require.NoError(t, users.Error)
	grants := users.Data[0].(*mqlLinodeUser).GetGrants()
	require.NoError(t, grants.Error)
	require.Len(t, grants.Data, 3)

	db := grants.Data[0].(*mqlLinodeUserGrant)
	dbRef := db.GetDatabase()
	require.NoError(t, dbRef.Error)
	require.NotNil(t, dbRef.Data)
	assert.Equal(t, int64(126), dbRef.Data.Id.Data)
	assert.True(t, db.GetVpc().IsNull(), "a database grant has no VPC")

	vpc := grants.Data[1].(*mqlLinodeUserGrant)
	vpcRef := vpc.GetVpc()
	require.NoError(t, vpcRef.Error)
	require.NotNil(t, vpcRef.Data)
	assert.Equal(t, "empty-vpc", vpcRef.Data.Label.Data)
	assert.True(t, vpc.GetDatabase().IsNull(), "a VPC grant has no database")

	gone := grants.Data[2].(*mqlLinodeUserGrant)
	require.NoError(t, gone.GetVpc().Error)
	assert.True(t, gone.GetVpc().IsNull(), "a VPC the list does not hold is null")
}

// Synthetic: scope strings in the space- and comma-separated forms the API
// documents, and an empty one.
func TestTokenScopes(t *testing.T) {
	assert.Equal(t, []string{"*"}, tokenScopes("*"))
	assert.Equal(t, []string{"linodes:read_only", "domains:read_write"}, tokenScopes("linodes:read_only domains:read_write"))
	assert.Equal(t, []string{"linodes:read_only", "domains:read_write"}, tokenScopes("linodes:read_only,domains:read_write"))
	assert.Empty(t, tokenScopes(""))
}

func TestTokens(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/profile/tokens": page(
			// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-personal-access-tokens
			`{"created":"2018-01-01T00:01:01","expiry":"2018-01-01T13:46:32","id":123,"label":"linode-cli","scopes":"*","token":"abcdefghijklmnop"}`,
			// Synthetic: a scoped token that never expires; the API documents a null expiry for those.
			`{"created":"2020-01-01T00:00:00","expiry":null,"id":124,"label":"ci","scopes":"linodes:read_only domains:read_only","token":"qrstuvwxyz012345"}`,
		),
	})
	tokens := r.GetTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)

	full := tokens.Data[0].(*mqlLinodeToken)
	assert.Equal(t, "linode-cli", full.Label.Data)
	assert.True(t, full.HasFullAccess.Data)
	assert.Equal(t, 13, full.ExpiresAt.Data.Hour())

	scoped := tokens.Data[1].(*mqlLinodeToken)
	assert.False(t, scoped.HasFullAccess.Data)
	assert.Equal(t, []any{"linodes:read_only", "domains:read_only"}, scoped.Scopes.Data)
	assert.True(t, scoped.ExpiresAt.IsNull(), "a token that never expires has a null expiry")
}

// Synthetic: a grants read that is refused; no target showed this. The
// failure is not remembered, so the second field asks again.
func TestUserGrantsErrorNotCached(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/account/users":                     page(userRestricted),
		"/account/users/example_user/grants": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	})
	users := r.GetUsers()
	require.NoError(t, users.Error)
	u := users.Data[0].(*mqlLinodeUser)
	require.Error(t, u.GetGlobalGrants().Error)
	require.Error(t, u.GetGrants().Error)
	assert.Equal(t, 2, calls.get("/account/users/example_user/grants"))
}

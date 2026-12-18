// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://workos.com/docs/reference/sso/connection, plus a
// connection without an organization.
const connectionsFixture = `{"object":"list","data":[{
  "object":"connection","id":"conn_1","organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT","connection_type":"OktaSAML",
  "name":"Foo Corp","state":"active","status":"linked",
  "domains":[{"id":"conn_domain_1","object":"connection_domain","domain":"foo-corp.com"}],
  "created_at":"2021-06-25T19:07:33.155Z","updated_at":"2021-06-25T19:08:33.155Z"
},{
  "object":"connection","id":"conn_2","connection_type":"GoogleOAuth","name":"Google","state":"inactive","domains":[]
}],"list_metadata":{"before":null,"after":null}}`

func TestSsoConnections(t *testing.T) {
	runtime, api := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/connections":   connectionsFixture,
	})
	root, err := rootResource(runtime)
	require.NoError(t, err)
	conns := root.GetSsoConnections()
	require.NoError(t, conns.Error)
	require.Len(t, conns.Data, 2)

	c1 := conns.Data[0].(*mqlWorkosSsoConnection)
	assert.Equal(t, "OktaSAML", c1.Type.Data)
	assert.True(t, c1.Active.Data)
	assert.Equal(t, []any{"foo-corp.com"}, c1.Domains.Data)
	org := c1.GetOrganization()
	require.NoError(t, org.Error)
	assert.Equal(t, "Foo Corporation", org.Data.Name.Data)

	c2 := conns.Data[1].(*mqlWorkosSsoConnection)
	assert.False(t, c2.Active.Data)
	noOrg := c2.GetOrganization()
	require.NoError(t, noOrg.Error)
	assert.True(t, noOrg.IsNull())

	// Resolving organizations reads the organization list once.
	assert.Equal(t, 1, api.count("/organizations"))
}

// Synthetic: the organizations of organizationsFixture own conn_1 and no
// connection respectively; each organization's list is a filter over the
// environment's single connection listing.
func TestOrganizationSsoConnectionsFilterRootList(t *testing.T) {
	runtime, api := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/connections":   connectionsFixture,
		"/directories": `{"data":[
		  {"object":"directory","id":"directory_1","organization_id":"org_2","name":"Bar","state":"linked","type":"okta scim v2.0"},
		  {"object":"directory","id":"directory_2","name":"Orphan","state":"unlinked","type":"workday"}
		],"list_metadata":{"before":null,"after":null}}`,
	})
	root, err := rootResource(runtime)
	require.NoError(t, err)
	orgs := root.GetOrganizations()
	require.NoError(t, orgs.Error)
	require.Len(t, orgs.Data, 2)

	foo := orgs.Data[0].(*mqlWorkosOrganization)
	bar := orgs.Data[1].(*mqlWorkosOrganization)

	fooConns := foo.GetSsoConnections()
	require.NoError(t, fooConns.Error)
	require.Len(t, fooConns.Data, 1)
	assert.Equal(t, "conn_1", fooConns.Data[0].(*mqlWorkosSsoConnection).Id.Data)
	barConns := bar.GetSsoConnections()
	require.NoError(t, barConns.Error)
	assert.NotNil(t, barConns.Data)
	assert.Empty(t, barConns.Data)

	fooDirs := foo.GetDirectories()
	require.NoError(t, fooDirs.Error)
	assert.Empty(t, fooDirs.Data)
	barDirs := bar.GetDirectories()
	require.NoError(t, barDirs.Error)
	require.Len(t, barDirs.Data, 1)
	assert.Equal(t, "directory_1", barDirs.Data[0].(*mqlWorkosDirectory).Id.Data)

	assert.Equal(t, 1, api.count("/connections"))
	assert.Equal(t, 1, api.count("/directories"))
}

// Synthetic: from https://workos.com/docs/reference/directory-sync/directory,
// .../directory-user and .../directory-group, plus a directory without
// metadata.
func TestDirectories(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/directories": `{"object":"list","data":[{
		  "object":"directory","id":"directory_1","domain":"foo-corp.com","name":"Foo Corp",
		  "organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT","state":"linked","type":"okta scim v2.0",
		  "metadata":{"users":{"active":12,"inactive":3},"groups":4},
		  "created_at":"2021-06-25T19:07:33.155Z","updated_at":"2021-06-25T19:08:33.155Z"
		},{
		  "object":"directory","id":"directory_2","name":"Bar","organization_id":"org_2","state":"invalid_credentials","type":"workday"
		}],"list_metadata":{"before":null,"after":null}}`,
		"/directories/directory_1/users": `{"data":[{
		  "object":"directory_user","id":"directory_user_1","idp_id":"2836","directory_id":"directory_1",
		  "organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT","first_name":"Marcelina","last_name":"Davis",
		  "email":"marcelina@example.com","state":"suspended","username":"marcelina@example.com",
		  "custom_attributes":{"department":"Engineering"},"role":{"slug":"member"},
		  "created_at":"2021-06-25T19:07:33.155Z","updated_at":"2021-06-25T19:07:33.155Z"
		}],"list_metadata":{"before":null,"after":null}}`,
		"/directories/directory_1/groups": `{"data":[{
		  "object":"directory_group","id":"directory_group_1","idp_id":"02grqrue4294w24","directory_id":"directory_1",
		  "organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT","name":"Developers"
		}],"list_metadata":{"before":null,"after":null}}`,
		"/authorization/organizations/org_01EHZNVPK3SFK441A1RGBFSHRT/roles": `{"object":"list","data":[
		  {"object":"role","id":"role_member","slug":"member","name":"Member","type":"EnvironmentRole","permissions":[]}
		]}`,
	})
	root, err := rootResource(runtime)
	require.NoError(t, err)
	dirs := root.GetDirectories()
	require.NoError(t, dirs.Error)
	require.Len(t, dirs.Data, 2)

	d1 := dirs.Data[0].(*mqlWorkosDirectory)
	assert.True(t, d1.Linked.Data)
	assert.Equal(t, int64(12), d1.ActiveUserCount.Data)
	assert.Equal(t, int64(3), d1.InactiveUserCount.Data)
	assert.Equal(t, int64(4), d1.GroupCount.Data)

	d2 := dirs.Data[1].(*mqlWorkosDirectory)
	assert.False(t, d2.Linked.Data)
	assert.Equal(t, "invalid_credentials", d2.State.Data)
	assert.True(t, d2.ActiveUserCount.IsNull())
	assert.True(t, d2.GroupCount.IsNull())
	assert.Equal(t, "", d2.Domain.Data)
	org := d2.GetOrganization()
	require.NoError(t, org.Error)
	assert.Equal(t, "Bar Inc", org.Data.Name.Data)

	users := d1.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 1)
	u := users.Data[0].(*mqlWorkosDirectoryUser)
	assert.Equal(t, "suspended", u.State.Data)
	assert.Equal(t, map[string]any{"department": "Engineering"}, u.CustomAttributes.Data)
	roles := u.GetRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 1)
	assert.Equal(t, "Member", roles.Data[0].(*mqlWorkosRole).Name.Data)

	groups := d1.GetGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 1)
	assert.Equal(t, "Developers", groups.Data[0].(*mqlWorkosDirectoryGroup).Name.Data)
}

// Synthetic: two connections from connectionsFixture, selected by id.
func TestSsoConnectionInit(t *testing.T) {
	runtime, api := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/connections":   connectionsFixture,
	})
	res, err := NewResource(runtime, "workos.ssoConnection", map[string]*llx.RawData{"id": llx.StringData("conn_2")})
	require.NoError(t, err)
	assert.Equal(t, "Google", res.(*mqlWorkosSsoConnection).Name.Data)

	_, err = NewResource(runtime, "workos.ssoConnection", map[string]*llx.RawData{"id": llx.StringData("conn_missing")})
	assert.ErrorContains(t, err, "not found")
	assert.Equal(t, 1, api.count("/connections"), "lookups reuse the listed connections")
}

// Synthetic: a directory listing as in TestDirectories, selected by id.
func TestDirectoryInit(t *testing.T) {
	runtime, api := newTestRuntime(t, map[string]string{
		"/directories": `{"data":[{"object":"directory","id":"directory_1","name":"Foo Corp","state":"linked","type":"okta scim v2.0"}],
		  "list_metadata":{"before":null,"after":null}}`,
	})
	res, err := NewResource(runtime, "workos.directory", map[string]*llx.RawData{"id": llx.StringData("directory_1")})
	require.NoError(t, err)
	assert.Equal(t, "Foo Corp", res.(*mqlWorkosDirectory).Name.Data)

	_, err = NewResource(runtime, "workos.directory", map[string]*llx.RawData{"id": llx.StringData("directory_9")})
	assert.ErrorContains(t, err, "not found")
	_, err = NewResource(runtime, "workos.directory", map[string]*llx.RawData{})
	assert.Error(t, err)
	assert.Equal(t, 1, api.count("/directories"))
}

// Synthetic: directory users carrying the groups key, as the directory user
// model of the WorkOS Go SDK declares it; u2 is in no group.
func directoryGroupRoutes(usersBody string) map[string]string {
	return map[string]string{
		"/directories": `{"data":[{"object":"directory","id":"directory_1","name":"Foo","state":"linked","type":"okta scim v2.0"}],
		  "list_metadata":{"before":null,"after":null}}`,
		"/directories/directory_1/users": usersBody,
		"/directories/directory_1/groups": `{"data":[
		  {"object":"directory_group","id":"g_dev","directory_id":"directory_1","name":"Developers"},
		  {"object":"directory_group","id":"g_ops","directory_id":"directory_1","name":"Ops"}
		],"list_metadata":{"before":null,"after":null}}`,
	}
}

func TestDirectoryGroupMembersFromOneListing(t *testing.T) {
	runtime, api := newTestRuntime(t, directoryGroupRoutes(`{"data":[
	  {"object":"directory_user","id":"u1","directory_id":"directory_1","state":"active","groups":[{"id":"g_dev"},{"id":"g_ops"}]},
	  {"object":"directory_user","id":"u2","directory_id":"directory_1","state":"active","groups":[]}
	],"list_metadata":{"before":null,"after":null}}`))
	d, err := NewResource(runtime, "workos.directory", map[string]*llx.RawData{"id": llx.StringData("directory_1")})
	require.NoError(t, err)
	dir := d.(*mqlWorkosDirectory)

	users := dir.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)
	for _, x := range users.Data {
		u := x.(*mqlWorkosDirectoryUser)
		groups := u.GetGroups()
		require.NoError(t, groups.Error)
		if u.Id.Data == "u1" {
			require.Len(t, groups.Data, 2)
			assert.Equal(t, "Developers", groups.Data[0].(*mqlWorkosDirectoryGroup).Name.Data)
		} else {
			assert.Empty(t, groups.Data)
		}
	}

	groups := dir.GetGroups()
	require.NoError(t, groups.Error)
	for _, x := range groups.Data {
		members := x.(*mqlWorkosDirectoryGroup).GetMembers()
		require.NoError(t, members.Error)
		require.Len(t, members.Data, 1)
		assert.Equal(t, "u1", members.Data[0].(*mqlWorkosDirectoryUser).Id.Data)
	}

	// One users listing and one groups listing, however many users and
	// groups are resolved.
	assert.Equal(t, 1, api.count("/directories/directory_1/users"))
	assert.Equal(t, 1, api.count("/directories/directory_1/groups"))
}

func TestDirectoryGroupMembersWithoutGroupsKey(t *testing.T) {
	// Synthetic: a listing whose users carry no groups key cannot answer
	// group membership, so each lookup asks the API.
	runtime, api := newTestRuntime(t, directoryGroupRoutes(`{"data":[
	  {"object":"directory_user","id":"u1","directory_id":"directory_1","state":"active"}
	],"list_metadata":{"before":null,"after":null}}`))
	d, err := NewResource(runtime, "workos.directory", map[string]*llx.RawData{"id": llx.StringData("directory_1")})
	require.NoError(t, err)
	dir := d.(*mqlWorkosDirectory)
	users := dir.GetUsers()
	require.NoError(t, users.Error)
	groups := users.Data[0].(*mqlWorkosDirectoryUser).GetGroups()
	require.NoError(t, groups.Error)
	assert.Equal(t, 1, api.count("/directories/directory_1/groups"), "the user's groups were asked for")

	members := dir.GetGroups()
	require.NoError(t, members.Error)
	m := members.Data[0].(*mqlWorkosDirectoryGroup).GetMembers()
	require.NoError(t, m.Error)
	assert.Equal(t, 2, api.count("/directories/directory_1/users"), "the group's users were asked for")
}

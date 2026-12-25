// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/weaviate/connection"
)

// Synthetic: a server refusing every access-control request; no live server
// was checked.
func TestAccessControlListsRefused(t *testing.T) {
	const serverID = "http://weaviate.test:8080"
	t.Run("roles", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			return testInstance(t, rt).roles()
		}, "read_roles")
	})
	t.Run("users", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			return testInstance(t, rt).users()
		}, "read_users")
	})
	t.Run("groups", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			return testInstance(t, rt).groups()
		}, "read_groups")
	})
	t.Run("role.assignedUsers", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			role, err := newWeaviateRole(rt, serverID, &connection.Role{Name: "articleReader"})
			require.NoError(t, err)
			return role.assignedUsers()
		}, "read_roles")
	})
	t.Run("role.assignedGroups", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			role, err := newWeaviateRole(rt, serverID, &connection.Role{Name: "articleReader"})
			require.NoError(t, err)
			return role.assignedGroups()
		}, "read_roles")
	})
	t.Run("group.roles", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			group, err := newWeaviateGroup(rt, serverID, "engineering", groupTypeOIDC)
			require.NoError(t, err)
			return group.roles()
		}, "read_groups", "read_roles")
	})
}

// Synthetic: a server without OpenID Connect answers 404 for groups; no live
// server was checked. That is an absence, so it stays an empty list with
// structured errors on.
func TestGroupsWithoutOIDCAreEmpty(t *testing.T) {
	enableStructuredErrors(t)
	list, err := testInstance(t, refusingServer(t, http.StatusNotFound)).groups()
	require.NoError(t, err)
	assert.Empty(t, list)
}

// Measured: Weaviate 1.41.3 in Docker without role-based access control,
// 2026-12-23, answers the group endpoint with this 500.
func TestGroupsWithoutRBAC(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":[{"message":"internal server error; details are in the server log"}]}`))
	}))
	defer srv.Close()
	instance := testInstance(t, serverRuntime(t, srv))
	instance.RbacEnabled.Data = false
	list, err := instance.groups()
	require.NoError(t, err)
	assert.Empty(t, list)
}

// Measured: Weaviate 1.29.0 in Docker, 2026-12-23. It has no endpoint for
// users, groups, or assignments by kind, and lists the users and groups of a
// role together.
func TestAccessControlOnWeaviate129(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := map[string]string{
			"/v1/authz/roles":               `[{"name":"custom","permissions":[{"action":"read_cluster"}]},{"name":"lowrole","permissions":[]},{"name":"viewer","permissions":[]}]`,
			"/v1/authz/roles/custom/users":  `["group:eng","group:eng/platform"]`,
			"/v1/authz/roles/lowrole/users": `["low-user"]`,
			"/v1/authz/roles/viewer/users":  `["group:eng/platform"]`,
		}[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			body = `{"code":404,"message":"path ` + r.URL.Path + ` was not found"}`
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	instance := testInstance(t, serverRuntime(t, srv))

	groupIDs := func(list []any) []string {
		ids := []string{}
		for _, g := range list {
			ids = append(ids, g.(*mqlWeaviateGroup).GroupId.Data)
		}
		return ids
	}

	roles, err := instance.roles()
	require.NoError(t, err)
	require.Len(t, roles, 3)
	custom, lowrole := roles[0].(*mqlWeaviateRole), roles[1].(*mqlWeaviateRole)

	assigned, err := custom.assignedGroups()
	require.NoError(t, err)
	assert.Equal(t, []string{"eng", "eng/platform"}, groupIDs(assigned))
	users, err := custom.assignedUsers()
	require.NoError(t, err)
	assert.Empty(t, users, "a group is not a user")
	users, err = lowrole.assignedUsers()
	require.NoError(t, err)
	assert.Equal(t, []any{"low-user"}, users)

	groups, err := instance.groups()
	require.NoError(t, err)
	require.Equal(t, []string{"eng", "eng/platform"}, groupIDs(groups))
	held, err := groups[1].(*mqlWeaviateGroup).roles()
	require.NoError(t, err)
	require.Len(t, held, 2)
	assert.Equal(t, "custom", held[0].(*mqlWeaviateRole).Name.Data)
	assert.Equal(t, "viewer", held[1].(*mqlWeaviateRole).Name.Data)

	_, err = instance.users()
	assert.ErrorIs(t, err, llx.ErrNotApplicable)
}

// Measured: Weaviate 1.24.26 in Docker, 2026-12-23, which has no access
// control, answers this 404 for roles and users.
func TestAccessControlNotSupported(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":404,"message":"path ` + r.URL.Path + ` was not found"}`))
	}))
	defer srv.Close()
	instance := testInstance(t, serverRuntime(t, srv))
	instance.RbacEnabled.Data = false
	roles, err := instance.roles()
	require.NoError(t, err)
	assert.Empty(t, roles)
	users, err := instance.users()
	require.NoError(t, err)
	assert.Empty(t, users)
}

// Measured: Weaviate 1.41.3 in Docker, 2026-12-23. A user holding only
// read_users sees the role names of other users and gets a 403 for the roles.
func TestPermissionsOfUnreadableRole(t *testing.T) {
	assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
		role, err := newWeaviateRole(rt, "http://weaviate.test:8080", &connection.Role{Name: "custom"})
		require.NoError(t, err)
		return role.permissions()
	}, "read_roles")
}

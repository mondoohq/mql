// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

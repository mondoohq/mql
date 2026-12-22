// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRolePath(t *testing.T) {
	// Measured: Keycloak 26.8.3, the realm and client role members endpoints
	// answered at these paths.
	assert.Equal(t, "/admin/realms/demo/roles/operator/users",
		rolePath("demo", false, "realm-uuid", "operator", "users"))
	assert.Equal(t, "/admin/realms/demo/clients/3f1c/roles/realm-admin/groups",
		rolePath("demo", true, "3f1c", "realm-admin", "groups"))

	// Synthetic: a role name carrying a slash or a space stays one segment.
	assert.Equal(t, "/admin/realms/demo/roles/team%2Fops%20lead/users",
		rolePath("demo", false, "", "team/ops lead", "users"))
}

// Role mappings come without attributes, which used to read as a role that has
// none, for every later query of that role too.
func TestAttributesOfARoleFirstSeenThroughAUser(t *testing.T) {
	realm := recordedRealm(t, nil)
	roles := recordedUsers(t, realm)["user002"].GetRoles()
	require.NoError(t, roles.Error)

	got := map[string]any{}
	for _, it := range roles.Data {
		role := it.(*mqlKeycloakRole)
		attributes := role.GetAttributes()
		require.NoError(t, attributes.Error)
		got[role.Name.Data] = attributes.Data
	}
	assert.Equal(t, map[string]any{
		"reader":             map[string]any{"k": []any{"v"}},
		"default-roles-shop": map[string]any{},
	}, got)
}

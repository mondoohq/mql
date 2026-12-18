// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestESRoleGlobalPrivilegesDecode(t *testing.T) {
	// Synthetic: a role with all three global privileges, in the shape of
	// GET /_security/role; no target showed this.
	var resp map[string]esRole
	require.NoError(t, json.Unmarshal([]byte(`{
		"delegated_admin": {
			"cluster": ["monitor"],
			"indices": [],
			"global": {
				"application": {"manage": {"applications": ["kibana-*"]}},
				"role": {"manage": {"indices": [
					{"names": ["logs-*"], "privileges": ["read", "view_index_metadata"]},
					{"names": ["metrics-*"], "privileges": ["read"]}
				]}},
				"profile": {"write": {"applications": ["app-1"]}}
			},
			"metadata": {}
		},
		"plain": {"cluster": ["monitor"], "indices": [], "metadata": {}}
	}`), &resp))

	g := resp["delegated_admin"].Global
	assert.Equal(t, []string{"kibana-*"}, g.Application.Manage.Applications)
	assert.Equal(t, []string{"app-1"}, g.Profile.Write.Applications)
	require.Len(t, g.Role.Manage.Indices, 2)
	assert.Equal(t, []string{"logs-*"}, g.Role.Manage.Indices[0].Names)
	assert.Equal(t, []string{"read", "view_index_metadata"}, g.Role.Manage.Indices[0].Privileges)
	assert.Equal(t, []string{"metrics-*"}, g.Role.Manage.Indices[1].Names)

	// Synthetic: a role without a global key has no global privileges, which
	// maps to empty lists.
	plain := resp["plain"].Global
	assert.Empty(t, plain.Application.Manage.Applications)
	assert.Empty(t, plain.Profile.Write.Applications)
	assert.Empty(t, plain.Role.Manage.Indices)
	assert.Equal(t, []any{}, toStringSlice(plain.Application.Manage.Applications))
}

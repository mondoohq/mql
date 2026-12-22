// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The groups of a user come without a count. Whichever record created the
// resource first used to decide what every later query saw.
func TestSubGroupsOfAGroupFirstSeenThroughAUser(t *testing.T) {
	groups := recordedUsers(t, recordedRealm(t, nil))["user002"].GetGroups()
	require.NoError(t, groups.Error)

	nested := map[string][]string{}
	for _, it := range groups.Data {
		group := it.(*mqlKeycloakGroup)
		assert.Equal(t, int64(1), group.GetSubGroupCount().Data, group.Path.Data)
		for _, sub := range group.GetSubGroups().Data {
			nested[group.Path.Data] = append(nested[group.Path.Data], sub.(*mqlKeycloakGroup).Path.Data)
		}
	}
	assert.Equal(t, map[string][]string{"/admins": {"/admins/ops"}, "/staff": {"/staff/ops"}}, nested)
}

func TestParentPath(t *testing.T) {
	// Measured: Keycloak 26.8.3.
	assert.Equal(t, []string{"admins"}, parentPath("/admins/ops"))
	assert.Empty(t, parentPath("/admins"))
	// Synthetic: a slash inside a name does not separate groups.
	assert.Equal(t, []string{"a~/b", "c"}, parentPath("/a~/b/c/d"))
	assert.Empty(t, parentPath("/a~/b"))
}

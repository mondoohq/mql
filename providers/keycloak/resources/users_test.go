// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected answers are those of Keycloak's own effective role endpoint,
// users/{id}/role-mappings/clients/{id}/composite: 22 realm-management roles
// for user002 and user004, none for user006 and user008.
func TestHasAdminRoleThroughGroups(t *testing.T) {
	want := map[string]bool{"user002": true, "user004": true, "user006": false, "user008": false}

	check := func(t *testing.T, realm *mqlKeycloakRealm) {
		got := map[string]bool{}
		for name, user := range recordedUsers(t, realm) {
			admin := user.GetHasAdminRole()
			require.NoError(t, admin.Error, name)
			got[name] = admin.Data
		}
		assert.Equal(t, want, got)
	}

	t.Run("recorded", func(t *testing.T) {
		check(t, recordedRealm(t, nil))
	})

	// Synthetic: older servers do not report the parent of a group.
	t.Run("without parentId", func(t *testing.T) {
		check(t, recordedRealm(t, func(path string, answer any) {
			groups, _ := answer.([]any)
			for _, group := range groups {
				if strings.Contains(path, "groups") {
					delete(group.(map[string]any), "parentId")
				}
			}
		}))
	})
}

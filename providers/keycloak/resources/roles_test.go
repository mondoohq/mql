// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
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

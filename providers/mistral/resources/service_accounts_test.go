// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

// Synthetic: a held role the catalog lists and one it no longer offers; no live account was checked.
func TestRoleArgs(t *testing.T) {
	catalog := map[string]mistralai.WorkspaceRole{
		"role-a": {UUID: "role-a", Name: "Deployer", Description: "Org-defined", IsCustomRole: true},
	}

	known := roleArgs("role-a", catalog)
	assert.Equal(t, "role-a", known["__id"].Value)
	assert.Equal(t, "Deployer", known["name"].Value)
	assert.Equal(t, "Org-defined", known["description"].Value)
	assert.Equal(t, true, known["isCustomRole"].Value)

	gone := roleArgs("role-z", catalog)
	assert.Equal(t, "role-z", gone["id"].Value)
	assert.Equal(t, llx.NilData, gone["name"])
	assert.Equal(t, llx.NilData, gone["description"])
	assert.Equal(t, llx.NilData, gone["isCustomRole"], "a role the catalog no longer offers must not read as built-in")
}

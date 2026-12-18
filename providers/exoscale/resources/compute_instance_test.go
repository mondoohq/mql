// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
)

func TestSSHKeyNames(t *testing.T) {
	assert.Empty(t, sshKeyNames(nil, nil))
	assert.Equal(t, []string{"a", "b"}, sshKeyNames(&v3.SSHKey{Name: "a"}, []v3.SSHKey{{Name: "a"}, {Name: "b"}}))
	assert.Equal(t, []string{"b"}, sshKeyNames(&v3.SSHKey{}, []v3.SSHKey{{Name: "b"}, {Name: ""}}))
}

// Synthetic: manager references as the API documents them; no organization
// was read.
func TestManagerID(t *testing.T) {
	assert.Equal(t, "np-1", managerID(&v3.Manager{ID: "np-1", Type: v3.ManagerTypeSKSNodepool}, v3.ManagerTypeSKSNodepool))
	// A plain instance pool is not an SKS node pool.
	assert.Equal(t, "", managerID(&v3.Manager{ID: "pool-1", Type: v3.ManagerTypeInstancePool}, v3.ManagerTypeSKSNodepool))
	assert.Equal(t, "", managerID(nil, v3.ManagerTypeSKSNodepool))
}

// Synthetic: a dedicated deploy target and the shared-infrastructure case.
func TestDeployTargetDict(t *testing.T) {
	assert.Equal(t, map[string]any{
		"id":          "dt-1",
		"name":        "dedicated-a",
		"type":        "dedicated",
		"description": "rack 4",
	}, deployTargetDict(&v3.DeployTarget{ID: "dt-1", Name: "dedicated-a", Type: v3.DeployTargetTypeDedicated, Description: "rack 4"}))
	assert.Nil(t, deployTargetDict(nil))
	assert.Nil(t, deployTargetDict(&v3.DeployTarget{}))
}

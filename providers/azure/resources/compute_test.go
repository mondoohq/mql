// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	compute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v9"
	"github.com/stretchr/testify/assert"
)

func TestVmFlexPreferredSize(t *testing.T) {
	t.Run("nil properties returns nil", func(t *testing.T) {
		assert.Nil(t, vmFlexPreferredSize(nil))
	})
	t.Run("no flex profile returns nil", func(t *testing.T) {
		assert.Nil(t, vmFlexPreferredSize(&compute.VirtualMachineProperties{}))
	})
	t.Run("flex profile returns preferred size", func(t *testing.T) {
		props := &compute.VirtualMachineProperties{
			FlexProfile: &compute.FlexProfile{PreferredVMSize: new("Standard_D4s_v5")},
		}
		got := vmFlexPreferredSize(props)
		if assert.NotNil(t, got) {
			assert.Equal(t, "Standard_D4s_v5", *got)
		}
	})
}

// principalId is a static field, so vmToMql has to set it, also to null for a
// VM without a system-assigned identity. Left unset, systemAssignedIdentity()
// has no principal to look up and both fields come back null.
func TestVmToMqlSetsPrincipalId(t *testing.T) {
	id := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/my-rg/providers/Microsoft.Compute/virtualMachines/my-vm"

	t.Run("system-assigned identity", func(t *testing.T) {
		principal := "11111111-1111-1111-1111-111111111111"
		systemAssigned := compute.ResourceIdentityTypeSystemAssigned
		vm, err := vmToMql(azureTestRuntime(), compute.VirtualMachine{
			ID:   &id,
			Name: ptr("my-vm"),
			Identity: &compute.VirtualMachineIdentity{
				Type:        &systemAssigned,
				PrincipalID: &principal,
			},
		})
		assert.NoError(t, err)
		assert.True(t, vm.PrincipalId.IsSet())
		assert.Equal(t, principal, vm.PrincipalId.Data)
	})

	t.Run("no identity", func(t *testing.T) {
		vm, err := vmToMql(azureTestRuntime(), compute.VirtualMachine{ID: &id, Name: ptr("my-vm")})
		assert.NoError(t, err)
		assert.True(t, vm.PrincipalId.IsSet())
		assert.True(t, vm.PrincipalId.IsNull())
	})
}

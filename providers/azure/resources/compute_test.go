// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	compute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v9"
	network "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v12"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

// vmWithReferences builds a VM that names one NIC, one OS disk and one data
// disk, in a runtime whose subscription lists already hold them. Synthetic IDs;
// the VM properties have the shape ARM returns.
func vmWithReferences(t *testing.T) (vm *mqlAzureSubscriptionComputeServiceVm, nic, ip, osDisk, dataDisk any) {
	t.Helper()
	runtime := runtimeForAsset(t, nil)
	prefix := "/subscriptions/sub-1/resourceGroups/rg/providers/"
	nicID := prefix + "Microsoft.Network/networkInterfaces/nic-1"
	ipID := prefix + "Microsoft.Network/publicIPAddresses/ip-1"
	osDiskID := prefix + "Microsoft.Compute/disks/os-1"
	dataDiskID := prefix + "Microsoft.Compute/disks/data-1"

	listed := func(resource, id string) any {
		res, err := CreateResource(runtime, resource, map[string]*llx.RawData{"id": llx.StringData(id)})
		require.NoError(t, err)
		return res
	}
	nic = listed(ResourceAzureSubscriptionNetworkServiceInterface, nicID)
	nic.(*mqlAzureSubscriptionNetworkServiceInterface).cacheIPConfigurations = []*network.InterfaceIPConfiguration{
		nil,
		{Properties: &network.InterfaceIPConfigurationPropertiesFormat{}},
		{Properties: &network.InterfaceIPConfigurationPropertiesFormat{PublicIPAddress: &network.PublicIPAddress{ID: &ipID}}},
	}
	ip = listed(ResourceAzureSubscriptionNetworkServiceIpAddress, ipID)
	osDisk = listed(ResourceAzureSubscriptionComputeServiceDisk, osDiskID)
	dataDisk = listed(ResourceAzureSubscriptionComputeServiceDisk, dataDiskID)

	svcArgs := func() map[string]*llx.RawData {
		return map[string]*llx.RawData{"subscriptionId": llx.StringData("sub-1")}
	}
	netSvc, err := NewResource(runtime, ResourceAzureSubscriptionNetworkService, svcArgs())
	require.NoError(t, err)
	netSvc.(*mqlAzureSubscriptionNetworkService).Interfaces = plugin.TValue[[]any]{Data: []any{nic}, State: plugin.StateIsSet}
	netSvc.(*mqlAzureSubscriptionNetworkService).PublicIpAddresses = plugin.TValue[[]any]{Data: []any{ip}, State: plugin.StateIsSet}
	compSvc, err := NewResource(runtime, ResourceAzureSubscriptionComputeService, svcArgs())
	require.NoError(t, err)
	compSvc.(*mqlAzureSubscriptionComputeService).Disks = plugin.TValue[[]any]{Data: []any{osDisk, dataDisk}, State: plugin.StateIsSet}

	// The VM record spells the resource group in upper case, as ARM does.
	upper := func(id string) string { return strings.Replace(id, "/rg/", "/RG/", 1) }
	vmRes, err := CreateResource(runtime, ResourceAzureSubscriptionComputeServiceVm, map[string]*llx.RawData{
		"id": llx.StringData(testVMID),
		"properties": llx.DictData(map[string]any{
			"networkProfile": map[string]any{"networkInterfaces": []any{
				map[string]any{"id": upper(nicID)},
			}},
			"storageProfile": map[string]any{
				"osDisk":    map[string]any{"managedDisk": map[string]any{"id": upper(osDiskID)}},
				"dataDisks": []any{map[string]any{"managedDisk": map[string]any{"id": upper(dataDiskID)}}},
			},
		}),
	})
	require.NoError(t, err)
	return vmRes.(*mqlAzureSubscriptionComputeServiceVm), nic, ip, osDisk, dataDisk
}

// A VM's interfaces, addresses and disks are the instances the subscription's
// lists hold. Fetching them again costs one call per reference per VM.
func TestVMReferencesComeFromTheSubscriptionLists(t *testing.T) {
	vm, nic, ip, osDisk, dataDisk := vmWithReferences(t)

	nics, err := vm.networkInterfaces()
	require.NoError(t, err)
	require.Len(t, nics, 1)
	assert.Same(t, nic, nics[0])

	ips, err := vm.publicIpAddresses()
	require.NoError(t, err)
	require.Len(t, ips, 1)
	assert.Same(t, ip, ips[0])

	disks, err := vm.dataDisks()
	require.NoError(t, err)
	require.Len(t, disks, 1)
	assert.Same(t, dataDisk, disks[0])

	os, err := vm.osDisk()
	require.NoError(t, err)
	assert.Same(t, osDisk, os)
}

// A resource the list cannot answer for has to reach the per-resource Get, so
// the lookup must say "not listed" instead of returning something else.
func TestListedReferencesMiss(t *testing.T) {
	vm, _, _, _, _ := vmWithReferences(t)

	other := "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/disks/unlisted"
	assert.Nil(t, listedDisk(vm.MqlRuntime, other))
	assert.Nil(t, listedInterface(vm.MqlRuntime, "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/unlisted"))

	foreign := "/subscriptions/sub-2/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/ip-1"
	assert.Nil(t, listedPublicIP(vm.MqlRuntime, foreign))
}

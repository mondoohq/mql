// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerregistry/armcontainerregistry/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnabledDisabledToBool(t *testing.T) {
	// Synthetic: the two enum values and an absent one; no target showed this.
	assert.Equal(t, true, enabledDisabledToBool(to.Ptr(armcontainerregistry.RegionalEndpointsEnabled)).Value)
	assert.Equal(t, false, enabledDisabledToBool(to.Ptr(armcontainerregistry.RegionalEndpointsDisabled)).Value)
	assert.Nil(t, enabledDisabledToBool(nil).Value)
}

func TestRegistryVirtualNetworkRulesToMql(t *testing.T) {
	// Synthetic: two registries admitting the same subnet, plus a nil rule and
	// one without a subnet; no target showed this.
	runtime := cacheIDTestRuntime()
	const subnet = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/build"
	const regA = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/a/networkRuleSet"
	const regB = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/b/networkRuleSet"

	a, err := registryVirtualNetworkRulesToMql(runtime, regA, []*armcontainerregistry.VirtualNetworkRule{
		nil,
		{Action: to.Ptr(armcontainerregistry.ActionAllow)},
		{VirtualNetworkSubnetResourceID: to.Ptr(subnet), Action: to.Ptr(armcontainerregistry.ActionAllow)},
	})
	require.NoError(t, err)
	b, err := registryVirtualNetworkRulesToMql(runtime, regB, []*armcontainerregistry.VirtualNetworkRule{
		{VirtualNetworkSubnetResourceID: to.Ptr(subnet)},
	})
	require.NoError(t, err)
	require.Len(t, a, 1)
	require.Len(t, b, 1)

	ruleA := a[0].(*mqlAzureSubscriptionContainerRegistryServiceRegistryNetworkRuleSetVirtualNetworkRule)
	ruleB := b[0].(*mqlAzureSubscriptionContainerRegistryServiceRegistryNetworkRuleSetVirtualNetworkRule)
	assert.Equal(t, "Allow", ruleA.Action.Data)
	assert.Equal(t, subnet, ruleA.cacheSubnetID)
	assert.True(t, ruleB.Action.IsNull())
	assert.NotEqual(t, ruleA.MqlID(), ruleB.MqlID())
}

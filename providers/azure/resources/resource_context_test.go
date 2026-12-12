// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: ARM resource IDs in the documented shape; no live resource was read.
func TestResourceGroupNameOf(t *testing.T) {
	cases := []struct {
		name    string
		id      string
		wantSub string
		wantRG  string
	}{
		{"top-level resource", "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Network/networkSecurityGroups/nsg1", "00000000-0000-0000-0000-000000000001", "rg-prod"},
		{"lower-case segment name", "/subscriptions/sub1/resourcegroups/RG-Prod/providers/Microsoft.Sql/servers/srv", "sub1", "RG-Prod"},
		{"nested child resource", "/subscriptions/sub1/resourceGroups/data/providers/Microsoft.Storage/storageAccounts/acc/blobServices/default/containers/logs", "sub1", "data"},
		{"subscription-level resource has no group", "/subscriptions/sub1/providers/Microsoft.Security/pricings/VirtualMachines", "", ""},
		{"empty id", "", "", ""},
		{"not an ARM id", "rg-prod", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub, rg := resourceGroupNameOf(tc.id)
			assert.Equal(t, tc.wantSub, sub)
			assert.Equal(t, tc.wantRG, rg)
		})
	}
}

func TestFindResourceGroupIgnoresCase(t *testing.T) {
	group := func(name string) *mqlAzureSubscriptionResourcegroup {
		return &mqlAzureSubscriptionResourcegroup{Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet}}
	}
	// Synthetic: a resource ID spelling its group in upper case, as ARM allows.
	a, b := group("rg-a"), group("rg-b")
	groups := []any{a, b}
	assert.Same(t, b, findResourceGroup(groups, "RG-B"))
	assert.Nil(t, findResourceGroup(groups, "rg-c"))
	assert.Nil(t, findResourceGroup(nil, "rg-a"))
}

func TestFindResourceIgnoresCase(t *testing.T) {
	res := func(id string) *mqlAzureSubscriptionResource {
		return &mqlAzureSubscriptionResource{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	// Synthetic: the typed resource and the generic list spell the provider
	// namespace in different case.
	nsg := res("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/web")
	vnet := res("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/web")
	list := []any{vnet, nsg}
	assert.Same(t, nsg, findResource(list, "/subscriptions/s/resourcegroups/rg/providers/microsoft.network/networksecuritygroups/web"))
	assert.Nil(t, findResource(list, "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/db"))
}

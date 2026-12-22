// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider can emit.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    VspherePlatform,
		Title:   "VMware vSphere",
		Family:  []string{Family},
		Kind:    []string{"api"},
		Runtime: []string{"vsphere"},
	},
	{
		Name:    EsxiPlatform,
		Title:   "VMware ESXi",
		Family:  []string{Family},
		Kind:    []string{inventory.AssetKindBaremetal},
		Runtime: []string{"vsphere-host"},
	},
	{
		Name:    VmPlatform,
		Title:   "VMware Virtual Machine",
		Family:  []string{Family},
		Kind:    []string{inventory.AssetKindCloudVM},
		Runtime: []string{"vsphere-vm"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

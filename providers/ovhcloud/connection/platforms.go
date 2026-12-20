// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// PlatformIdOvhcloudAccount prefixes the platform id of an OVHcloud account,
// which is keyed by the account's nichandle.
const PlatformIdOvhcloudAccount = "//platformid.api.mondoo.app/runtime/ovhcloud/account/"

// Platforms is the static catalog of platforms this provider can emit. It is
// written by hand: add an entry for every platform the provider sets.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "ovhcloud-account",
		Title:   "OVHcloud Account",
		Family:  []string{"ovhcloud"},
		Kind:    []string{"api"},
		Runtime: []string{"ovhcloud"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewAccountPlatform returns the platform of an OVHcloud account asset.
func NewAccountPlatform(nichandle string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "ovhcloud", "account", nichandle},
	}
	PlatformByName("ovhcloud-account").Apply(pf)
	return pf
}

// NewAccountIdentifier returns the platform id of an OVHcloud account.
func NewAccountIdentifier(nichandle string) string {
	return PlatformIdOvhcloudAccount + nichandle
}

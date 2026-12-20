// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider can emit. The
// build exports it into dist/namecheap.json.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "namecheap",
		Title:   "Namecheap Account",
		Family:  []string{"namecheap"},
		Kind:    []string{"api"},
		Runtime: []string{"namecheap"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdNamecheapAccount prefixes the platform id of the account asset.
const PlatformIdNamecheapAccount = "//platformid.api.mondoo.app/runtime/namecheap/account/"

// PlatformInfo returns the platform of the account asset.
func (c *NamecheapConnection) PlatformInfo() *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "namecheap", "account", c.AccountID()},
	}
	PlatformByName("namecheap").Apply(pf)
	return pf
}

// PlatformID returns the platform id of the account asset.
func (c *NamecheapConnection) PlatformID() string {
	return PlatformIdNamecheapAccount + c.AccountID()
}

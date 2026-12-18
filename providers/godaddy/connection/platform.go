// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider can emit. The
// build exports it into dist/godaddy.json.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "godaddy",
		Title:   "GoDaddy Account",
		Family:  []string{"godaddy"},
		Kind:    []string{"api"},
		Runtime: []string{"godaddy"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdGodaddyAccount prefixes the platform id of the account asset.
const PlatformIdGodaddyAccount = "//platformid.api.mondoo.app/runtime/godaddy/account/"

// PlatformInfo returns the platform of the account asset.
func (c *GodaddyConnection) PlatformInfo() *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "godaddy", "account", c.accountID},
	}
	PlatformByName("godaddy").Apply(pf)
	return pf
}

// PlatformID returns the platform id of the account asset.
func (c *GodaddyConnection) PlatformID() string {
	return PlatformIdGodaddyAccount + c.accountID
}

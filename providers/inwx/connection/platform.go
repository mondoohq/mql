// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider can emit. The
// build exports it into dist/inwx.json.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "inwx",
		Title:   "INWX Account",
		Family:  []string{"inwx"},
		Kind:    []string{"api"},
		Runtime: []string{"inwx"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdInwxAccount prefixes the platform id of the account asset.
const PlatformIdInwxAccount = "//platformid.api.mondoo.app/runtime/inwx/account/"

// PlatformInfo returns the platform of the account asset.
func (c *InwxConnection) PlatformInfo() *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "inwx", "account", c.AssetID()},
	}
	PlatformByName("inwx").Apply(pf)
	return pf
}

// PlatformID returns the platform id of the account asset.
func (c *InwxConnection) PlatformID() string {
	return PlatformIdInwxAccount + c.AssetID()
}

// AssetID identifies the account asset. OTE accounts are separate from
// production accounts and their ids can repeat, so an OTE account id is
// prefixed with "ote-".
func (c *InwxConnection) AssetID() string {
	if c.IsOTE() {
		return "ote-" + c.AccountID()
	}
	return c.AccountID()
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider emits. It is
// written by hand: add an entry for every platform the provider can set.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "heroku-account",
		Title:   "Heroku Account",
		Family:  []string{"heroku"},
		Kind:    []string{"api"},
		Runtime: []string{"heroku"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdHerokuAccount prefixes the platform ID of a Heroku account asset.
const PlatformIdHerokuAccount = "//platformid.api.mondoo.app/runtime/heroku/account/"

// NewHerokuAccountPlatform returns the platform of a Heroku account asset.
func NewHerokuAccountPlatform(accountID string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "heroku", "account", accountID},
	}
	PlatformByName("heroku-account").Apply(pf)
	return pf
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// PlatformIDPrefix is the platform id prefix for a CircleCI asset.
const PlatformIDPrefix = "//platformid.api.mondoo.app/runtime/circleci/"

// Platforms is the static catalog of platforms this provider can emit. The
// build exports it into dist/circleci.json. Add an entry here for every
// platform an asset of this provider can carry.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "circleci",
		Title:   "CircleCI",
		Family:  []string{"circleci"},
		Kind:    []string{"api"},
		Runtime: []string{"circleci"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewPlatform is the platform of a CircleCI account asset.
func NewPlatform() *inventory.Platform {
	pf := &inventory.Platform{}
	PlatformByName("circleci").Apply(pf)
	return pf
}

// AccountPlatformID identifies the asset by the account the token belongs
// to. A personal API token reads every organization its user is a member of,
// so the account is the one thing the asset's content is scoped to.
func AccountPlatformID(userID string) string {
	return PlatformIDPrefix + "user/" + userID
}

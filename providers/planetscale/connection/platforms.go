// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// PlatformOrganization is the platform of a scanned PlanetScale organization.
const PlatformOrganization = "planetscale-organization"

// Platforms is the static catalog of platforms this provider sets on an
// asset. The build exports it into dist/planetscale.json.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    PlatformOrganization,
		Title:   "PlanetScale Organization",
		Family:  []string{"planetscale"},
		Kind:    []string{"api"},
		Runtime: []string{"planetscale"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// OrganizationPlatformID is the platform ID of an organization asset.
func OrganizationPlatformID(org string) string {
	return "//platformid.api.mondoo.app/runtime/planetscale/organization/" + org
}

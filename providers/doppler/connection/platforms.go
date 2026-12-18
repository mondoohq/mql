// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/doppler.json so the CLI and generated docs can list
// what the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "doppler-workplace",
		Title:   "Doppler Workplace",
		Family:  []string{"doppler"},
		Kind:    []string{"api"},
		Runtime: []string{"doppler"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdDopplerWorkplace prefixes the platform id of a Doppler workplace.
const PlatformIdDopplerWorkplace = "//platformid.api.mondoo.app/runtime/doppler/workplace/"

// NewWorkplacePlatform returns the platform of a Doppler workplace asset.
func NewWorkplacePlatform(workplaceID string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "doppler", "workplace", workplaceID},
	}
	PlatformByName("doppler-workplace").Apply(pf)
	return pf
}

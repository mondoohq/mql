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
		Name:    "cloudfoundry-foundation",
		Title:   "Cloud Foundry Foundation",
		Family:  []string{"cloudfoundry"},
		Kind:    []string{"api"},
		Runtime: []string{"cloudfoundry"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdFoundation is the prefix of the platform ID of a Cloud Foundry
// foundation.
const PlatformIdFoundation = "//platformid.api.mondoo.app/runtime/cloudfoundry/foundation/"

// NewFoundationPlatform returns the platform of a Cloud Foundry foundation.
func NewFoundationPlatform(host string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"paas", "cloudfoundry", host},
	}
	PlatformByName("cloudfoundry-foundation").Apply(pf)
	return pf
}

// NewFoundationIdentifier returns the platform ID of a foundation, which is
// known by the host of its API.
func NewFoundationIdentifier(host string) string {
	return PlatformIdFoundation + host
}

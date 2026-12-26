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
		Name:    "ejbca-instance",
		Title:   "EJBCA Instance",
		Family:  []string{"ejbca"},
		Kind:    []string{"api"},
		Runtime: []string{"ejbca"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdInstance is the prefix of the platform ID of an EJBCA instance.
const PlatformIdInstance = "//platformid.api.mondoo.app/runtime/ejbca/instance/"

// NewInstancePlatform returns the platform of an EJBCA instance.
func NewInstancePlatform(host string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"pki", "ejbca", host},
	}
	PlatformByName("ejbca-instance").Apply(pf)
	return pf
}

// NewInstanceIdentifier returns the platform ID of an EJBCA instance. An
// instance is known by the host and port of its REST API.
func NewInstanceIdentifier(host string) string {
	return PlatformIdInstance + host
}

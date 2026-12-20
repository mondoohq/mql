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
		Name:    "env0-organization",
		Title:   "env0 Organization",
		Family:  []string{"env0"},
		Kind:    []string{"api"},
		Runtime: []string{"env0"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdEnv0Organization prefixes the platform ID of an organization asset.
const PlatformIdEnv0Organization = "//platformid.api.mondoo.app/runtime/env0/organization/"

// NewOrganizationPlatform returns the platform of an env0 organization asset.
func NewOrganizationPlatform(orgID string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "env0", "organization", orgID},
	}
	PlatformByName("env0-organization").Apply(pf)
	return pf
}

// NewOrganizationIdentifier returns the platform ID of an env0 organization.
func NewOrganizationIdentifier(orgID string) string {
	return PlatformIdEnv0Organization + orgID
}

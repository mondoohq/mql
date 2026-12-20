// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider can emit. It is
// written by hand: add an entry for every platform the provider sets.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "buildkite-organization",
		Title:   "Buildkite Organization",
		Family:  []string{"buildkite"},
		Kind:    []string{"api"},
		Runtime: []string{"buildkite"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdBuildkiteOrganization prefixes the platform ID of an organization.
const PlatformIdBuildkiteOrganization = "//platformid.api.mondoo.app/runtime/buildkite/organization/"

// NewOrganizationPlatform returns the platform of an organization asset.
func NewOrganizationPlatform(slug string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "buildkite", "organization", slug},
	}
	PlatformByName("buildkite-organization").Apply(pf)
	return pf
}

// NewOrganizationIdentifier returns the platform ID of an organization asset.
func NewOrganizationIdentifier(slug string) string {
	return PlatformIdBuildkiteOrganization + slug
}

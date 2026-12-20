// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// PlatformOrganization is the platform of a scanned Fly.io organization.
const PlatformOrganization = "flyio-organization"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/flyio.json, and policy lint reads it from there.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    PlatformOrganization,
		Title:   "Fly.io Organization",
		Family:  []string{"flyio"},
		Kind:    []string{"api"},
		Runtime: []string{"flyio"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewOrganizationPlatform returns the platform of a Fly.io organization asset.
func NewOrganizationPlatform() *inventory.Platform {
	p := &inventory.Platform{}
	PlatformByName(PlatformOrganization).Apply(p)
	return p
}

// NewOrganizationIdentifier returns the platform id of a Fly.io organization,
// keyed on the organization's id, which is unique across Fly.io.
func NewOrganizationIdentifier(orgID string) string {
	return "//platformid.api.mondoo.app/runtime/flyio/organization/" + orgID
}

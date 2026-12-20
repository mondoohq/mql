// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	DiscoveryAll           = "all"
	DiscoveryAuto          = "auto"
	DiscoveryOrganizations = "organizations"
)

// PlatformOrganization is the platform of an HCP Terraform or Terraform
// Enterprise organization asset.
const PlatformOrganization = "tfe-organization"

const platformIDPrefix = "//platformid.api.mondoo.app/runtime/tfe/"

// Platforms is the static catalog of platforms this provider can emit.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    PlatformOrganization,
		Title:   "HCP Terraform Organization",
		Family:  []string{"tfe"},
		Kind:    []string{"api"},
		Runtime: []string{"tfe"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewOrganizationPlatform builds the platform of an organization asset.
func NewOrganizationPlatform(organization string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "tfe", organization},
	}
	PlatformByName(PlatformOrganization).Apply(pf)
	return pf
}

// NewOrganizationPlatformID builds the platform id of an organization asset.
// The external id (org-...) survives a rename of the organization; the
// hostname keeps two instances apart.
func NewOrganizationPlatformID(hostname, externalID string) string {
	return platformIDPrefix + "hostname/" + hostname + "/organization/" + externalID
}

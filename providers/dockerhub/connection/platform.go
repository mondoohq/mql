// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider sets on an asset.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "dockerhub-organization",
		Title:   "Docker Hub Organization",
		Family:  []string{"dockerhub"},
		Kind:    []string{"api"},
		Runtime: []string{"dockerhub"},
	},
	{
		Name:    "dockerhub-account",
		Title:   "Docker Hub Account",
		Family:  []string{"dockerhub"},
		Kind:    []string{"api"},
		Runtime: []string{"dockerhub"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

const (
	platformIDOrganization = "//platformid.api.mondoo.app/runtime/dockerhub/organization/"
	platformIDAccount      = "//platformid.api.mondoo.app/runtime/dockerhub/account/"
)

// Docker Hub namespaces are case-insensitive, so ids use the lowercase form.

func OrganizationPlatformID(org string) string {
	return platformIDOrganization + strings.ToLower(org)
}

func AccountPlatformID(user string) string {
	return platformIDAccount + strings.ToLower(user)
}

func NewOrganizationPlatform(org string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "dockerhub", "organization", strings.ToLower(org)},
	}
	PlatformByName("dockerhub-organization").Apply(pf)
	return pf
}

func NewAccountPlatform(user string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "dockerhub", "account", strings.ToLower(user)},
	}
	PlatformByName("dockerhub-account").Apply(pf)
	return pf
}

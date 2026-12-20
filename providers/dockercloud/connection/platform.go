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
		Name:    "dockercloud-organization",
		Title:   "Docker Organization",
		Family:  []string{"dockercloud"},
		Kind:    []string{"api"},
		Runtime: []string{"dockercloud"},
	},
	{
		Name:    "dockercloud-account",
		Title:   "Docker Account",
		Family:  []string{"dockercloud"},
		Kind:    []string{"api"},
		Runtime: []string{"dockercloud"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

const (
	platformIDOrganization = "//platformid.api.mondoo.app/runtime/dockercloud/organization/"
	platformIDAccount      = "//platformid.api.mondoo.app/runtime/dockercloud/account/"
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
		TechnologyUrlSegments: []string{"saas", "dockercloud", "organization", strings.ToLower(org)},
	}
	PlatformByName("dockercloud-organization").Apply(pf)
	return pf
}

func NewAccountPlatform(user string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "dockercloud", "account", strings.ToLower(user)},
	}
	PlatformByName("dockercloud-account").Apply(pf)
	return pf
}

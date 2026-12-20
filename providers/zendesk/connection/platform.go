// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/zendesk.json so the CLI, policy lint and generated docs
// can list what the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "zendesk-account",
		Title:   "Zendesk Account",
		Family:  []string{"zendesk"},
		Kind:    []string{"api"},
		Runtime: []string{"zendesk"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

const PlatformIdZendeskAccount = "//platformid.api.mondoo.app/runtime/zendesk/account/"

// NewZendeskAccountPlatform returns the platform of a Zendesk account asset.
func NewZendeskAccountPlatform(subdomain string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "zendesk", "account", subdomain},
	}
	PlatformByName("zendesk-account").Apply(pf)
	return pf
}

// NewZendeskAccountIdentifier returns the platform ID of a Zendesk account.
func NewZendeskAccountIdentifier(subdomain string) string {
	return PlatformIdZendeskAccount + subdomain
}

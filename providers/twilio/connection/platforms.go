// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// PlatformIdTwilioAccount prefixes the platform ID of a Twilio account asset.
const PlatformIdTwilioAccount = "//platformid.api.mondoo.app/runtime/twilio/account/"

// Platforms is the static catalog of platforms this provider can emit. It is
// written by hand: add an entry for every platform an asset can carry.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "twilio-account",
		Title:   "Twilio Account",
		Family:  []string{"twilio"},
		Kind:    []string{"api"},
		Runtime: []string{"twilio"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewTwilioAccountPlatform returns the platform of a Twilio account asset.
func NewTwilioAccountPlatform(accountSid string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "twilio", accountSid},
	}
	PlatformByName("twilio-account").Apply(pf)
	return pf
}

// NewTwilioAccountIdentifier returns the platform ID of a Twilio account.
func NewTwilioAccountIdentifier(accountSid string) string {
	return PlatformIdTwilioAccount + accountSid
}

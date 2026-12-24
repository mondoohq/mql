// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"strconv"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider can emit.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "digicert-account",
		Title:   "DigiCert CertCentral Account",
		Family:  []string{"digicert"},
		Kind:    []string{"api"},
		Runtime: []string{"digicert"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformIdAccount is the prefix of the platform ID of a CertCentral account.
// The instance is part of the ID, since account IDs are assigned per instance.
const PlatformIdAccount = "//platformid.api.mondoo.app/runtime/digicert/"

// NewAccountPlatform returns the platform of a CertCentral account.
func NewAccountPlatform(region string, accountID int64) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "digicert", region, "account", strconv.FormatInt(accountID, 10)},
	}
	PlatformByName("digicert-account").Apply(pf)
	return pf
}

// NewAccountIdentifier returns the platform ID of a CertCentral account.
func NewAccountIdentifier(region string, accountID int64) string {
	return PlatformIdAccount + region + "/account/" + strconv.FormatInt(accountID, 10)
}

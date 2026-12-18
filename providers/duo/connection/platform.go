// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// platformIDPrefix is the platform id prefix of a Duo account, identified by
// its Admin API hostname.
const platformIDPrefix = "//platformid.api.mondoo.app/runtime/duo/apihost/"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/duo.json so the CLI and generated docs can list what the
// provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "duo", Title: "Cisco Duo", Family: []string{"duo"}, Kind: []string{"api"}, Runtime: []string{"duo"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewDuoPlatform describes a Duo account asset, from its catalog entry.
func NewDuoPlatform() *inventory.Platform {
	pf := &inventory.Platform{}
	PlatformByName("duo").Apply(pf)
	return pf
}

// PlatformID returns the platform id of the Duo account behind apiHostname.
func PlatformID(apiHostname string) string {
	return platformIDPrefix + apiHostname
}

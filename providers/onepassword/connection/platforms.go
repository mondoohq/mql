// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/onepassword.json.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "onepassword-account",
		Title:   "1Password Account",
		Family:  []string{"onepassword"},
		Kind:    []string{"api"},
		Runtime: []string{"onepassword"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

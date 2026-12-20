// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "go.mondoo.com/mql/providers-sdk/v1/plugin"

// Platforms is the static catalog of platforms this provider can set on an
// asset. It is written by hand: add an entry for every platform the provider
// emits.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "linode-account",
		Title:   "Linode Account",
		Family:  []string{"linode"},
		Kind:    []string{"api"},
		Runtime: []string{"linode"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

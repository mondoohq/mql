// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// platformIDPrefix is the platform id prefix of a LaunchDarkly account.
const platformIDPrefix = "//platformid.api.mondoo.app/runtime/launchdarkly/account/"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/launchdarkly.json so the CLI and generated docs can
// list what the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "launchdarkly", Title: "LaunchDarkly", Family: []string{"launchdarkly"}, Kind: []string{"api"}, Runtime: []string{"launchdarkly"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewLaunchdarklyPlatform describes a LaunchDarkly account asset, from its
// catalog entry.
func NewLaunchdarklyPlatform() *inventory.Platform {
	pf := &inventory.Platform{}
	PlatformByName("launchdarkly").Apply(pf)
	return pf
}

// PlatformID returns the platform id of the LaunchDarkly account with the
// given ID.
func PlatformID(accountID string) string {
	return platformIDPrefix + accountID
}

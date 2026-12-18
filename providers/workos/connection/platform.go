// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	DiscoveryAll  = "all"
	DiscoveryAuto = "auto"

	PlatformEnvironment = "workos"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/workos.json so the CLI and generated docs can list what
// the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: PlatformEnvironment, Title: "WorkOS Environment", Family: []string{"workos"}, Kind: []string{"api"}, Runtime: []string{"workos"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// PlatformID is the asset identifier of the environment an API key belongs
// to, built from the key's fingerprint.
func PlatformID(keyID string) string {
	return "//platformid.api.mondoo.app/runtime/workos/environment/" + keyID
}

// NewEnvironmentPlatform returns the platform of a WorkOS environment.
func NewEnvironmentPlatform() *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "workos"},
	}
	PlatformByName(PlatformEnvironment).Apply(pf)
	return pf
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// PlatformWorkspace is the platform of a Bitbucket Cloud workspace asset.
const PlatformWorkspace = "bitbucket-workspace"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/bitbucket.json, where cnspec policy lint reads the
// platform names and families a policy filter may use, so every platform the
// provider sets on an asset must come from an entry here.
var Platforms = []*plugin.PlatformInfo{
	{Name: PlatformWorkspace, Title: "Bitbucket Workspace", Family: []string{"bitbucket"}, Kind: []string{"api"}, Runtime: []string{"bitbucket"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for a platform name, or nil.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewWorkspacePlatform is the platform of a workspace asset, built from its
// catalog entry.
func NewWorkspacePlatform() *inventory.Platform {
	pf := &inventory.Platform{}
	PlatformByName(PlatformWorkspace).Apply(pf)
	return pf
}

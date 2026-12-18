// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const platformIDAccount = "//platformid.api.mondoo.app/runtime/tencentcloud/account/"

// Platforms is the static catalog of platforms the tencentcloud provider sets
// on an asset. The build exports it into dist/tencentcloud.json, where policy
// linting reads the valid platform and family names.
var Platforms = []*plugin.PlatformInfo{
	{Name: "tencentcloud-account", Title: "Tencent Cloud account", Family: []string{"tencentcloud"}, Kind: []string{"api"}, Runtime: []string{"tencentcloud"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewAccountPlatform returns the platform for a Tencent Cloud account asset.
func NewAccountPlatform(ownerUin string) *inventory.Platform {
	p := &inventory.Platform{
		Title:                 "Tencent Cloud account " + ownerUin,
		TechnologyUrlSegments: []string{"technology=tencentcloud", "kind=account", "account=" + ownerUin},
	}
	PlatformByName("tencentcloud-account").Apply(p)
	return p
}

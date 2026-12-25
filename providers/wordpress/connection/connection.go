// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/wordpress.json so the CLI and generated docs can
// list what the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "wordpress", Title: "WordPress", Family: []string{"wordpress"}, Kind: []string{"api"}, Runtime: []string{"wordpress"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

type WordpressConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset
}

func NewWordpressConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*WordpressConnection, error) {
	return &WordpressConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}, nil
}

func (c *WordpressConnection) Name() string {
	return "wordpress"
}

func (c *WordpressConnection) Asset() *inventory.Asset {
	return c.asset
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/hetzner/connection"
	"go.mondoo.com/mql/providers/hetzner/provider"
)

var Config = plugin.Provider{
	Name: "hetzner",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "hetzner",
	ID:      "go.mondoo.com/mql/providers/hetzner",
	Version: "14.5.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "hetzner",
			Use:   "hetzner",
			Short: "a Hetzner Cloud project",
			Long: fmt.Sprintf(`
Use the hetzner provider to query servers, volumes, networks, load balancers,
and other resources in a Hetzner Cloud project.

Authenticate with a Hetzner Cloud API token:

  cnspec shell hetzner --token <api-token>

You can also pass the token via the %s environment variable.

If you use the hcloud CLI, you can reuse its contexts instead. Without a
token, mql reads the active context from ~/.config/hcloud/cli.toml
(or the file named by %s). To pick a different context:

  cnspec shell hetzner --context <context-name>

or set the %s environment variable.

Discovery splits the project into firewalls, load balancers, and Storage
Boxes by default. Servers are discovered with --discover servers or
--discover all. Narrow discovery with labels or locations:

  cnspec scan hetzner --discover servers --filters label:env=production
  cnspec scan hetzner --filters label:team=web,api --filters exclude:label:lifecycle=temporary
  cnspec scan hetzner --filters locations=fsn1,nbg1 --filters exclude:locations=ash

Every include label must match; a label with several values matches any of
them. The same filters narrow hetzner.servers, hetzner.firewalls,
hetzner.loadBalancers, and hetzner.storageBoxes.
`, connection.HCLOUD_TOKEN_VAR, connection.HCLOUD_CONFIG_VAR, connection.HCLOUD_CONTEXT_VAR),
			MinArgs: 0,
			MaxArgs: 0,
			Discovery: []string{
				connection.DiscoveryAuto,
				connection.DiscoveryAll,
				connection.DiscoveryFirewalls,
				connection.DiscoveryLoadBalancers,
				connection.DiscoveryStorageBoxes,
				connection.DiscoveryServers,
			},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Hetzner Cloud API token (env: HCLOUD_TOKEN)",
				},
				{
					Long:    connection.OPTION_CONTEXT,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Name of the hcloud CLI context to read the token from (env: HCLOUD_CONTEXT)",
				},
				{
					Long:    connection.OPTION_ENDPOINT,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Override the Hetzner Cloud API endpoint (env: HCLOUD_ENDPOINT)",
				},
				{
					Long:    "filters",
					Type:    plugin.FlagType_KeyValue,
					Default: "",
					Desc:    "Filter discovered assets, e.g., --filters label:env=production,staging --filters exclude:label:lifecycle=temporary --filters locations=fsn1,nbg1 --filters exclude:locations=ash",
				},
			},
		},
	},
}

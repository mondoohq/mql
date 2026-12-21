// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/providers/digitalocean/provider"
)

var Config = plugin.Provider{
	Name: "digitalocean",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "digitalocean",
	ID:      "go.mondoo.com/mql/providers/digitalocean",
	Version: "14.16.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "digitalocean",
			Use:   "digitalocean",
			Short: "a DigitalOcean account",
			Long: `Use the digitalocean provider to query resources in a DigitalOcean account.

Examples:
  cnspec shell digitalocean --token <api-token>
  cnspec shell digitalocean
  cnspec shell digitalocean --context staging
  cnspec scan digitalocean --discover all --filters tags=production
  cnspec scan digitalocean --discover all --filters projects=web,data

Notes:
  Without the token flag, the provider reads DIGITALOCEAN_TOKEN, then DIGITALOCEAN_ACCESS_TOKEN,
  then the token that doctl stored with 'doctl auth init'. To use another doctl auth context,
  pass --context or set DIGITALOCEAN_CONTEXT.
`,
			MinArgs: 0,
			MaxArgs: 0,
			Discovery: []string{
				connection.DiscoveryAuto,
				connection.DiscoveryAll,
				connection.DiscoveryDatabases,
				connection.DiscoveryKubernetes,
				connection.DiscoveryLoadBalancers,
				connection.DiscoveryFirewalls,
				connection.DiscoverySpacesBuckets,
				connection.DiscoveryGradientaiAgents,
				connection.DiscoveryApps,
				connection.DiscoveryFunctions,
				connection.DiscoveryMicroDroplets,
			},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "DigitalOcean personal access token (env: DIGITALOCEAN_TOKEN)",
				},
				{
					Long:    "context",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "doctl auth context whose token to use when no token is given (env: DIGITALOCEAN_CONTEXT)",
				},
				{
					Long:    "filters",
					Type:    plugin.FlagType_KeyValue,
					Default: "",
					Desc:    "Filter discovered assets, e.g., --filters regions=nyc1,sfo3 --filters exclude:regions=ams3 --filters tags=production,web --filters exclude:tags=temporary --filters projects=<name-or-id>,... --filters exclude:projects=<name-or-id>",
				},
			},
		},
	},
}

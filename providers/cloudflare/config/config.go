// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/providers/cloudflare/provider"
)

var Config = plugin.Provider{
	Name: "cloudflare",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	// A connection reports the concrete kind through ConnectRes.Root.
	Root:    "cloudflare",
	ID:      "go.mondoo.com/mql/providers/cloudflare",
	Version: "14.11.0",
	// Every root carries `asset`, which core owns (ADR 042). Parsed
	// certificates are network.certificate resources.
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "cloudflare",
			Use:   "cloudflare",
			Short: "a Cloudflare account",
			Long: `Use the cloudflare provider to query resources in your Cloudflare account, including zones, DNS records, and account settings.

Examples:
  cnspec shell cloudflare --token <access_token>
  cnspec scan cloudflare --token <access_token>

Notes:
  If you set the CLOUDFLARE_API_TOKEN environment variable, you can omit the token flag.
  Without either, the provider uses the login of the wrangler CLI (wrangler login).
  CLOUDFLARE_TOKEN is deprecated and will be removed in Mondoo 16.
`,
			Discovery: []string{
				connection.DiscoveryAll,
				connection.DiscoveryAuto,
				connection.DiscoveryZones,
				connection.DiscoveryAccounts,
			},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Cloudflare API token for authentication (defaults to CLOUDFLARE_API_TOKEN, then the wrangler login)",
				},
			},
		},
	},
}

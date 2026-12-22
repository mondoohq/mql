// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/flyio/connection"
	"go.mondoo.com/mql/providers/flyio/provider"
)

var Config = plugin.Provider{
	Name: "flyio",
	// The scanned organization is the asset, rooted at `flyio` (ADR 031).
	Root:    "flyio",
	ID:      "go.mondoo.com/mql/providers/flyio",
	Version: "14.0.2",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "flyio",
			Use:   "flyio",
			Short: "a Fly.io organization",
			Long: `Use the flyio provider to query the configuration and security posture of a Fly.io organization: its members, tokens, apps, machines, volumes, IP addresses, TLS certificates and secret names.

Examples:
  cnspec shell flyio --token <api_token> --org <org_slug>
  cnspec scan flyio --token <api_token> --org <org_slug>

Notes:
  If you set the FLY_API_TOKEN environment variable, you can omit the token flag.
  Without --org (or FLY_ORG), the scan uses your personal organization.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Fly.io API token for authentication",
				},
				{
					Long:    "org",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Slug of the Fly.io organization to scan (default: personal)",
				},
			},
		},
	},
}

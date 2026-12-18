// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/planetscale/connection"
	"go.mondoo.com/mql/providers/planetscale/provider"
)

var Config = plugin.Provider{
	Name:    "planetscale",
	ID:      "go.mondoo.com/mql/providers/planetscale",
	Version: "14.0.0",
	// The scanned asset is a PlanetScale organization (ADR 031).
	Root: "planetscale.organization",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "planetscale",
			Use:   "planetscale",
			Short: "a PlanetScale organization",
			Long: `Use the planetscale provider to query the security posture and configuration of a PlanetScale organization: its members, databases, branches, credentials, service tokens, backup policies and deploy requests.

Examples:
  cnspec shell planetscale --organization <org> --token-id <service_token_id> --token <service_token>
  cnspec scan planetscale --organization <org>

Notes:
  If you set the PLANETSCALE_SERVICE_TOKEN_ID and PLANETSCALE_SERVICE_TOKEN environment variables, you can omit the token flags.
  If you set PLANETSCALE_ORG, or the token has access to a single organization, you can omit --organization.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "PlanetScale organization to scan",
				},
				{
					Long:    "token-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "PlanetScale service token ID",
				},
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "PlanetScale service token",
				},
			},
		},
	},
	Platforms: connection.Platforms,
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=planetscale"},
			Key:          "organization",
			Title:        "Organization",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": nil,
			},
		},
	},
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/grafana/connection"
	"go.mondoo.com/mql/providers/grafana/provider"
)

var Config = plugin.Provider{
	Name: "grafana",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "grafana",
	ID:      "go.mondoo.com/mql/providers/grafana",
	Version: "14.0.15",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "grafana",
			Use:   "grafana",
			Short: "a Grafana organization",
			Long: `Use the grafana provider to query resources in a Grafana organization.

Examples:
  cnspec shell grafana --url https://myorg.grafana.net --token <api-token>
  cnspec scan grafana --url https://myorg.grafana.net --token <api-token>

Notes:
  If you set the GRAFANA_TOKEN environment variable, you can omit the token flag.
  If you set the GRAFANA_URL environment variable, you can omit the url flag.
  To sign in as a user instead of with a token, pass --user and --password
  (or set GRAFANA_USER and GRAFANA_PASSWORD). Reading the server and database
  settings needs a Grafana server admin.
`,
			MinArgs:   0,
			MaxArgs:   0,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Grafana service account token",
				},
				{
					Long:    "url",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Grafana instance URL (e.g., https://myorg.grafana.net)",
				},
				{
					Long:    "user",
					Short:   "u",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Grafana user for basic authentication, used instead of a token (server settings need a server admin)",
				},
				{
					Long:        "password",
					Short:       "p",
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Password of the Grafana user",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=grafana"},
			Key:          "kind",
			Title:        "Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"org": nil,
			},
		},
	},
}

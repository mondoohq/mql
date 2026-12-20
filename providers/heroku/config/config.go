// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
	"go.mondoo.com/mql/providers/heroku/provider"
)

var Config = plugin.Provider{
	Name: "heroku",
	// The account is the only kind of asset this provider hands out (ADR 031).
	Root:    "heroku",
	ID:      "go.mondoo.com/mql/providers/heroku",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "heroku",
			Use:   "heroku",
			Short: "a Heroku account",
			Long: `Use the heroku provider to query the configuration and security posture of a Heroku account, its teams, apps, Private Spaces and pipelines.

Examples:
  cnspec shell heroku --api-key <api_key>
  cnspec scan heroku --api-key <api_key>

Notes:
  If you set the HEROKU_API_KEY environment variable, you can omit the api-key flag.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "api-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Heroku API key (or set HEROKU_API_KEY)",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

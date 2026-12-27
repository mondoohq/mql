// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
	"go.mondoo.com/mql/providers/aiven/provider"
)

var Config = plugin.Provider{
	Name:    "aiven",
	Root:    "aiven",
	ID:      "go.mondoo.com/mql/providers/aiven",
	Version: "14.0.2",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "aiven",
			Use:   "aiven",
			Short: "an Aiven account",
			Long: `Use the aiven provider to query the configuration and security posture of your Aiven organizations, projects and services.

Examples:
  mql shell aiven --token <api_token>
  cnspec scan aiven --token <api_token>
  cnspec scan aiven --token <api_token> --discover services

Notes:
  If you set the AIVEN_TOKEN environment variable, you can omit the token flag.
`,
			Discovery: []string{
				connection.DiscoveryAuto,
				connection.DiscoveryAll,
				connection.DiscoveryProjects,
				connection.DiscoveryServices,
			},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Aiven API token",
				},
				{
					Long:    connection.OptionAPIURL,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Aiven API base URL (defaults to https://api.aiven.io)",
				},
			},
		},
	},
}

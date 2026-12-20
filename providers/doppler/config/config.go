// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/doppler/connection"
	"go.mondoo.com/mql/providers/doppler/provider"
)

var Config = plugin.Provider{
	Name: "doppler",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "doppler",
	ID:      "go.mondoo.com/mql/providers/doppler",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "doppler",
			Use:   "doppler",
			Short: "a Doppler workplace",
			Long: `Use the doppler provider to query the access posture of a Doppler workplace:
users, groups, roles, service accounts and their tokens, projects, environments,
configs, service tokens, trusted IPs, integrations and syncs. Secret values are
never read; secrets are listed by name only.

Examples:
  cnspec shell doppler --token <api_token>
  cnspec scan doppler --token <api_token>
  cnspec scan doppler --identity <identity_id> --identity-token-file <path>

Notes:
  If you set the ` + connection.TokenEnvVar + ` environment variable, you can omit the token flag.
  A personal or service account token with read access to the workplace sees
  everything; a service token sees only its own config.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Doppler API token (personal or service account token)",
				},
				{
					Long:    "identity",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Doppler service account identity ID for OIDC authentication (use with --identity-token-file)",
				},
				{
					Long:    "identity-token-file",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path to the OIDC identity token file exchanged for a short-lived service account token (use with --identity)",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

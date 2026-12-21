// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/providers/env0/provider"
)

var Config = plugin.Provider{
	Name: "env0",
	// The asset this provider hands out is an env0 organization (ADR 031).
	Root:    "env0",
	ID:      "go.mondoo.com/mql/providers/env0",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "env0",
			Use:   "env0",
			Short: "an env0 organization",
			Long: `Use the env0 provider to query the configuration and security posture of an env0 organization: settings, users and roles, teams, projects and their policies, templates, environments, variables, credentials, API keys, agents, approval policies, custom flows, and notifications.

Examples:
  cnspec shell env0 --api-key <key_id> --api-secret <key_secret>
  cnspec scan env0 --api-key <key_id> --api-secret <key_secret> --organization-id <organization_id>

Notes:
  If you set the ENV0_API_KEY and ENV0_API_SECRET environment variables, you can omit the api-key and api-secret flags.
  The organization-id flag (or ENV0_ORGANIZATION_ID) is needed only when the API key can access more than one organization.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "api-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "env0 API key ID",
				},
				{
					Long:        "api-secret",
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "env0 API key secret",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:    "organization-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "env0 organization to scan, when the API key can access several",
				},
				{
					Long:    "api-endpoint",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "env0 API endpoint (default https://api.env0.com)",
				},
			},
		},
	},
}

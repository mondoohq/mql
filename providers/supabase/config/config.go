// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/supabase/connection"
	"go.mondoo.com/mql/providers/supabase/provider"
)

var Config = plugin.Provider{
	Name: "supabase",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "supabase",
	ID:      "go.mondoo.com/mql/providers/supabase",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "supabase",
			Use:   "supabase",
			Short: "a Supabase organization or project",
			Long: `Use the supabase provider to query the configuration and security posture of your Supabase organizations and projects.

The token is a Supabase personal access token, created under Account >
Access Tokens in the Supabase dashboard, or an OAuth access token issued to
a Supabase OAuth app. It reaches every organization and project the account
can access. The provider only reads: database checks run catalog queries
through the read-only query endpoint and never read table rows.

Examples:
  cnspec shell supabase --token <access_token>
  cnspec scan supabase --token <access_token>
  cnspec scan supabase --token <access_token> --organization <org_slug>

Notes:
  If you set the SUPABASE_ACCESS_TOKEN environment variable, you can omit the token flag.
`,
			Discovery: []string{
				connection.DiscoveryAll,
				connection.DiscoveryAuto,
				connection.DiscoveryOrganizations,
				connection.DiscoveryProjects,
			},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Supabase personal access token or OAuth access token",
				},
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Scope the scan to a single Supabase organization (slug)",
				},
			},
		},
	},
}

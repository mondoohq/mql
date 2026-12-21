// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/sentry/connection"
	"go.mondoo.com/mql/providers/sentry/provider"
)

var Config = plugin.Provider{
	Name: "sentry",
	// The organization is the asset and the root of its tree (ADR 031).
	Root:    "sentry.organization",
	ID:      "go.mondoo.com/mql/providers/sentry",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:    "sentry",
			Use:     "sentry [organization]",
			Short:   "a Sentry organization",
			MaxArgs: 1,
			Long: `Use the sentry provider to query the security settings, members, teams, projects, client keys,
integrations, and alerts of a Sentry organization on sentry.io or a self-hosted Sentry server.

Create an auth token under Settings > Account > Personal Tokens (or an internal integration)
with read scopes: org:read, member:read, team:read, project:read, and alerts:read.

Examples:
  cnspec shell sentry my-org --token <auth_token>
  cnspec scan sentry --organization my-org --token <auth_token>
  cnspec scan sentry my-org --url https://de.sentry.io --token <auth_token>
  cnspec scan sentry my-org --url https://sentry.example.com --token <auth_token>

Notes:
  If you set the SENTRY_AUTH_TOKEN, SENTRY_ORG, and SENTRY_URL environment variables, you can
  omit the token, the organization, and the url. The url defaults to https://sentry.io.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Sentry auth token",
				},
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Slug of the Sentry organization",
				},
				{
					Long:    "url",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "URL of the Sentry server, for example https://de.sentry.io or a self-hosted server (default https://sentry.io)",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=sentry"},
			Key:          "host",
			Title:        "Server",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": {
					Key:   "organization",
					Title: "Organization",
					Values: map[string]*inventory.AssetUrlBranch{
						"*": nil,
					},
				},
			},
		},
	},
}

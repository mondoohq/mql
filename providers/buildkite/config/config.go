// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/buildkite/connection"
	"go.mondoo.com/mql/providers/buildkite/provider"
)

var Config = plugin.Provider{
	Name: "buildkite",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "buildkite",
	ID:      "go.mondoo.com/mql/providers/buildkite",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "buildkite",
			Use:   "buildkite",
			Short: "a Buildkite organization",
			Long: `Use the buildkite provider to query the configuration and security posture of a Buildkite organization.

The token is a Buildkite API access token. Grant it the read scopes of the
resources to scan (read_organizations, read_teams, read_pipelines,
read_clusters, read_agents, read_suites) and GraphQL access, which the
organization's security settings, members, agent tokens, API access tokens and
rules are read through.

Examples:
  cnspec shell buildkite --organization <org_slug> --token <api_token>
  cnspec scan buildkite --organization <org_slug>

Notes:
  If you set the BUILDKITE_API_TOKEN and BUILDKITE_ORGANIZATION_SLUG environment
  variables, you can omit the token and organization flags.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Buildkite API access token",
				},
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Slug of the Buildkite organization to scan",
				},
			},
		},
	},
}

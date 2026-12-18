// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/bitbucket/connection"
	"go.mondoo.com/mql/providers/bitbucket/provider"
)

var Config = plugin.Provider{
	Name:    "bitbucket",
	ID:      "go.mondoo.com/mql/providers/bitbucket",
	Version: "14.0.0",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root: "bitbucket",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "14.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "bitbucket",
			Use:   "bitbucket",
			Short: "a Bitbucket Cloud workspace",
			Long: fmt.Sprintf(`
Use the bitbucket provider to query workspaces, projects, repositories,
branch restrictions, deploy keys, and the members and groups of a Bitbucket
Cloud workspace.

Authentication uses either a workspace, project or repository Access Token:

  cnspec shell bitbucket --workspace <workspace-slug> --token <token>

or an Atlassian account email and API token with Bitbucket scopes:

  cnspec shell bitbucket --workspace <workspace-slug> --email <email> --api-token <api-token>

You can also use the default environment variables '%s', '%s', '%s', and
'%s' to provide your workspace and credentials.
`,
				connection.BITBUCKET_WORKSPACE_VAR,
				connection.BITBUCKET_EMAIL_VAR,
				connection.BITBUCKET_TOKEN_VAR,
				connection.BITBUCKET_API_TOKEN_VAR,
			),
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_WORKSPACE,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Bitbucket workspace slug (e.g. acme-corp)",
				},
				{
					Long:    connection.OPTION_EMAIL,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Atlassian account email, required together with --api-token",
				},
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Bitbucket workspace, project or repository Access Token (Bearer auth)",
				},
				{
					Long:    connection.OPTION_API_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Atlassian account API token with Bitbucket scopes, required together with --email (Basic auth)",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

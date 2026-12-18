// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dockerhub/connection"
	"go.mondoo.com/mql/providers/dockerhub/provider"
)

var Config = plugin.Provider{
	Name: "dockerhub",
	// The provider serves one asset kind, rooted at `dockerhub` (ADR 031).
	Root:    "dockerhub",
	ID:      "go.mondoo.com/mql/providers/dockerhub",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "dockerhub",
			Use:   "dockerhub",
			Short: "a Docker Hub organization or account",
			Long: `Use the dockerhub provider to query the configuration and security posture of a Docker Hub
organization or account: members, invites, teams, repositories and their team permissions,
access tokens, organization settings and audit logs. It does not scan container images.

Examples:
  cnspec shell dockerhub --user <user> --token <access_token> --organization <org>
  cnspec scan dockerhub --user <user> --token <access_token> --organization <org>
  cnspec scan dockerhub --user <org> --token <organization_access_token> --organization <org>

Notes:
  If you set the DOCKERHUB_USERNAME and DOCKERHUB_TOKEN environment variables, you can omit
  the user and token flags. DOCKERHUB_ORGANIZATION sets the organization.
  The token is a personal access token or an organization access token. Without an
  organization, the scan covers the account's own repositories and personal access tokens.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "user",
					Short:   "u",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Docker Hub username, or the organization name for an organization access token",
				},
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Docker Hub personal access token or organization access token",
				},
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Docker Hub organization to scan",
				},
			},
		},
	},
}

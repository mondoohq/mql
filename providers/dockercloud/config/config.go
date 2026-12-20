// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dockercloud/connection"
	"go.mondoo.com/mql/providers/dockercloud/provider"
)

var Config = plugin.Provider{
	Name: "dockercloud",
	// The provider serves one asset kind, rooted at `dockercloud` (ADR 031).
	Root:    "dockercloud",
	ID:      "go.mondoo.com/mql/providers/dockercloud",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:    "dockercloud",
			Use:     "dockercloud",
			Aliases: []string{"dockerhub"},
			Short:   "a Docker organization or account (Docker Hub and Docker Sandboxes)",
			Long: `Use the dockercloud provider to query the configuration and security posture of a Docker
organization or account. For Docker Hub: members, invites, teams, repositories and their team
permissions, access tokens, organization settings and audit logs. For Docker Sandboxes: the
organization's AI Governance policies, and the account's Cloud sandboxes and personal policies.
It does not scan container images.

Examples:
  cnspec shell dockercloud --user <user> --token <access_token> --organization <org>
  cnspec scan dockercloud --user <user> --token <access_token> --organization <org>
  cnspec scan dockercloud --user <org> --token <organization_access_token> --organization <org>
  mql shell dockerhub --user <user> --token <access_token> --organization <org>

Notes:
  dockerhub is an alias of the dockercloud connector.
  If you set the DOCKERHUB_USERNAME and DOCKERHUB_TOKEN environment variables, you can omit
  the user and token flags. DOCKERHUB_ORGANIZATION sets the organization.
  The token is a personal access token or an organization access token. Without an
  organization, the scan covers the account's own repositories and personal access tokens.
  Cloud sandboxes and personal policies need a personal access token with Cloud Sandboxes
  access. AI Governance policies need the AI Governance plan.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "user",
					Short:   "u",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Docker ID, or the organization name for an organization access token",
				},
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Docker personal access token or organization access token",
				},
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Docker organization to scan",
				},
			},
		},
	},
}

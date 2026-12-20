// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tfe/connection"
	"go.mondoo.com/mql/providers/tfe/provider"
)

var Config = plugin.Provider{
	Name: "tfe",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	// A connection reports the concrete kind through ConnectRes.Root.
	Root:    "tfe",
	ID:      "go.mondoo.com/mql/providers/tfe",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "tfe",
			Use:   "tfe",
			Short: "an HCP Terraform or Terraform Enterprise instance",
			Long: `Use the tfe provider to query the configuration and security posture of
HCP Terraform and Terraform Enterprise organizations: members, teams and their
access, projects, workspaces, variables, policy sets, VCS connections, SSH keys
and API tokens.

Connecting discovers every organization the API token can read as its own
asset. Scope the connection to one organization with --organization.

Examples:
  cnspec shell tfe --token <api_token>
  cnspec scan tfe --token <api_token> --organization <organization>
  cnspec scan tfe --token <api_token> --hostname tfe.example.com

Notes:
  Set TFE_TOKEN, TFE_HOSTNAME or TFE_ORGANIZATION to omit the matching flags.
  The hostname defaults to app.terraform.io (HCP Terraform).
`,
			Discovery: []string{
				connection.DiscoveryAll,
				connection.DiscoveryAuto,
				connection.DiscoveryOrganizations,
			},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP Terraform or Terraform Enterprise API token",
				},
				{
					Long:    "hostname",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Hostname of the instance (defaults to app.terraform.io)",
				},
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Scope the connection to a single organization",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=tfe"},
			Key:          "organization",
			Title:        "Organization",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": nil,
			},
		},
	},
}

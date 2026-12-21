// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/databricks/connection"
	"go.mondoo.com/mql/providers/databricks/provider"
)

var Config = plugin.Provider{
	Name: "databricks",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "databricks",
	ID:      "go.mondoo.com/mql/providers/databricks",
	Version: "14.5.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	Platforms: connection.Platforms,
	ConnectionTypes: []string{
		provider.DefaultConnectionType,
	},
	Connectors: []plugin.Connector{
		{
			Name:  "databricks",
			Use:   "databricks",
			Short: "a Databricks account or workspace",
			Long: `Use the databricks provider to query the security posture of a Databricks
account and its workspaces.

Connecting to the account console (OAuth M2M service principal) discovers every
workspace as a child asset. You can also connect a single workspace directly
with a personal access token.

Examples:
  cnspec shell databricks --account-id <account-id> --client-id <id> --client-secret <secret>
  cnspec shell databricks --host <workspace-url> --token <pat>
  cnspec shell databricks --profile <profile>

Notes:
  Set DATABRICKS_ACCOUNT_ID, DATABRICKS_HOST, DATABRICKS_CLIENT_ID,
  DATABRICKS_CLIENT_SECRET, DATABRICKS_TOKEN, or DATABRICKS_WAREHOUSE_ID to omit
  the matching flags.

  Profiles in ~/.databrickscfg work as they do for the Databricks CLI, including
  logins from 'databricks auth login'. Without flags or DATABRICKS_* variables,
  the default profile is used. A profile can supply host and account_id.

  Governed tags are read through a SQL warehouse: pass --warehouse-id when
  connecting a single workspace. Workspaces discovered from the account console
  report tag fields as not applicable.

  For Azure- or GCP-hosted Databricks, override --host with the account console
  host (accounts.azuredatabricks.net or accounts.gcp.databricks.com).
`,
			Discovery: []string{
				connection.DiscoveryAuto,
				connection.DiscoveryAll,
				connection.DiscoveryWorkspaces,
			},
			Flags: []plugin.Flag{
				{
					Long:    "account-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Databricks account id (connects to the account console and discovers workspaces)",
				},
				{
					Long:    "host",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Databricks host (account console host, or a workspace URL for a direct connect)",
				},
				{
					Long:    "client-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "OAuth M2M service principal client id",
				},
				{
					Long:    "client-secret",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "OAuth M2M service principal client secret",
				},
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Personal access token for a direct workspace connect",
				},
				{
					Long:    "profile",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Profile in the Databricks config file to authenticate with (or set DATABRICKS_CONFIG_PROFILE)",
				},
				{
					Long:    "auth-type",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Databricks auth method to use, such as pat, oauth-m2m, or databricks-cli (or set DATABRICKS_AUTH_TYPE)",
				},
				{
					Long:    "config-file",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path of the Databricks config file, default ~/.databrickscfg (or set DATABRICKS_CONFIG_FILE)",
				},
				{
					Long:    "warehouse-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "SQL warehouse id used for governed-tag reads in a directly connected workspace",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=databricks"},
			Key:          "kind",
			Title:        "Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"account": {
					PathSegments: []string{"kind=account"},
					Key:          "account",
					Title:        "Account",
					Values: map[string]*inventory.AssetUrlBranch{
						"*": {
							Key:   "workspace",
							Title: "Workspace",
							Values: map[string]*inventory.AssetUrlBranch{
								"*": nil,
							},
						},
					},
				},
				"workspace": {
					PathSegments: []string{"kind=workspace"},
					Key:          "workspace",
					Title:        "Workspace",
					Values: map[string]*inventory.AssetUrlBranch{
						"*": nil,
					},
				},
			},
		},
	},
}

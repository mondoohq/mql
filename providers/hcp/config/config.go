// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/hcp/connection"
	"go.mondoo.com/mql/providers/hcp/provider"
)

var Config = plugin.Provider{
	Name: "hcp",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "hcp",
	ID:      "go.mondoo.com/mql/providers/hcp",
	Version: "14.1.2",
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
			Name:  "hcp",
			Use:   "hcp",
			Short: "a HashiCorp Cloud Platform organization",
			Long: `Use the hcp provider to query the security posture of a HashiCorp Cloud
Platform (HCP) organization and the products provisioned beneath it.

Connecting to an organization discovers every project and, within each
project, the Vault, Consul, and Boundary clusters, the Packer registry, and
the Waypoint applications as child assets. Scope the connection to a single
project with --project-id.

Authenticate with an HCP service principal (client id and client secret),
an HCP credential file, workload identity federation (an OIDC token the
workload already holds, such as from GitHub Actions, GitLab CI or a Kubernetes
service account, exchanged with an HCP workload identity provider), or an HCP
access token obtained elsewhere.

Examples:
  cnspec shell hcp --client-id <id> --client-secret <secret>
  cnspec shell hcp --credential-file ./cred_file.json
  cnspec shell hcp --workload-identity-provider iam/project/<project-id>/service-principal/<name>/workload-identity-provider/<name> --identity-token-file /path/to/token
  cnspec shell hcp --access-token <token>
  cnspec shell hcp --org-id <org-id> --client-id <id> --client-secret <secret>
  cnspec shell hcp --project-id <project-id> --client-id <id> --client-secret <secret>
  cnspec shell hcp --geography eu --client-id <id> --client-secret <secret>

Notes:
  Set HCP_CLIENT_ID, HCP_CLIENT_SECRET, HCP_CRED_FILE, HCP_ACCESS_TOKEN,
  HCP_ORGANIZATION_ID, HCP_PROJECT_ID, or HCP_GEOGRAPHY to omit the matching
  flags. An access token is not renewed, so it must outlive the scan.
`,
			Discovery: []string{
				connection.DiscoveryAuto,
				connection.DiscoveryAll,
				connection.DiscoveryProjects,
				connection.DiscoveryVaultClusters,
				connection.DiscoveryConsulClusters,
				connection.DiscoveryBoundaryClusters,
				connection.DiscoveryPackerRegistries,
				connection.DiscoveryWaypointApplications,
			},
			Flags: []plugin.Flag{
				{
					Long:    "client-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP service principal client id",
				},
				{
					Long:    "client-secret",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP service principal client secret",
				},
				{
					Long:    "access-token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP access token, sent as is and not renewed; defaults to HCP_ACCESS_TOKEN",
				},
				{
					Long:    "credential-file",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path to an HCP credential file (workload identity or service principal key); defaults to HCP_CRED_FILE",
				},
				{
					Long:    "workload-identity-provider",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP workload identity provider resource name (iam/project/.../workload-identity-provider/...) for workload identity federation",
				},
				{
					Long:    "identity-token-file",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path to OIDC identity token file for Workload Identity Federation",
				},
				{
					Long:    "org-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP organization id (defaults to the service principal's organization)",
				},
				{
					Long:    "project-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP project id for a single-project connect",
				},
				{
					Long:    connection.OptionGeography,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HCP geography to connect to: us (default) or eu; defaults to HCP_GEOGRAPHY",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=hcp"},
			Key:          "organization",
			Title:        "Organization",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": {
					Key:   "project",
					Title: "Project",
					Values: map[string]*inventory.AssetUrlBranch{
						"*": {
							Key:   "resource",
							Title: "Resource",
							Values: map[string]*inventory.AssetUrlBranch{
								"*": nil,
							},
						},
					},
				},
			},
		},
	},
}

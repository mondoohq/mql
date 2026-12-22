// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mongodbatlas/connection"
	"go.mondoo.com/mql/providers/mongodbatlas/provider"
)

var Config = plugin.Provider{
	Name: "mongodbatlas",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "mongodbatlas",
	ID:      "go.mondoo.com/mql/providers/mongodbatlas",
	Version: "14.4.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
	Platforms: connection.Platforms,
	ConnectionTypes: []string{
		provider.DefaultConnectionType,
	},
	Connectors: []plugin.Connector{
		{
			Name:  "mongodbatlas",
			Use:   "mongodbatlas",
			Short: "a MongoDB Atlas organization or project",
			Long: `Use the mongodbatlas provider to query the security posture of a MongoDB Atlas
organization and its projects.

Connecting to an organization discovers every project as a child asset. You can
also scope the connection to a single project with --project-id.

Authenticate with a programmatic API key (public/private) or a service account
(client id/secret). Without either, the provider uses the profile that the
atlas CLI saved in its config.toml (API key, service account, or the login of
` + "`atlas auth login`" + `). Select a profile with --profile or MONGODB_ATLAS_PROFILE.

Examples:
  cnspec shell mongodbatlas --org-id <org-id> --public-key <public> --private-key <private>
  cnspec shell mongodbatlas --project-id <project-id> --client-id <id> --client-secret <secret>
  cnspec shell mongodbatlas --profile <atlas-cli-profile>

Notes:
  Set MONGODB_ATLAS_ORG_ID, MONGODB_ATLAS_PROJECT_ID, MONGODB_ATLAS_PUBLIC_KEY
  (or MONGODB_ATLAS_PUBLIC_API_KEY), MONGODB_ATLAS_PRIVATE_KEY (or
  MONGODB_ATLAS_PRIVATE_API_KEY), MONGODB_ATLAS_CLIENT_ID, or
  MONGODB_ATLAS_CLIENT_SECRET to omit the matching flags. The atlas CLI's MCLI_*
  names (MCLI_ORG_ID, MCLI_PUBLIC_API_KEY, ...) work too.
`,
			Discovery: []string{
				connection.DiscoveryAuto,
				connection.DiscoveryAll,
				connection.DiscoveryProjects,
			},
			Flags: []plugin.Flag{
				{
					Long:    "org-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "MongoDB Atlas organization id; connects to the org and discovers projects (env MONGODB_ATLAS_ORG_ID)",
				},
				{
					Long:    "project-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "MongoDB Atlas project id for a single-project connect (env MONGODB_ATLAS_PROJECT_ID)",
				},
				{
					Long:    "public-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Programmatic API key public key (env MONGODB_ATLAS_PUBLIC_KEY or MONGODB_ATLAS_PUBLIC_API_KEY)",
				},
				{
					Long:    "private-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Programmatic API key private key (env MONGODB_ATLAS_PRIVATE_KEY or MONGODB_ATLAS_PRIVATE_API_KEY)",
				},
				{
					Long:    "client-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Service account OAuth client id (env MONGODB_ATLAS_CLIENT_ID)",
				},
				{
					Long:    "client-secret",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Service account OAuth client secret (env MONGODB_ATLAS_CLIENT_SECRET)",
				},
				{
					Long:    "profile",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "atlas CLI profile to read credentials from (default: MONGODB_ATLAS_PROFILE, else the CLI's only or default profile)",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=atlas"},
			Key:          "kind",
			Title:        "Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"org": {
					PathSegments: []string{"kind=org"},
					Key:          "org",
					Title:        "Organization",
					Values: map[string]*inventory.AssetUrlBranch{
						"*": {
							Key:   "project",
							Title: "Project",
							Values: map[string]*inventory.AssetUrlBranch{
								"*": nil,
							},
						},
					},
				},
				"project": {
					PathSegments: []string{"kind=project"},
					Key:          "project",
					Title:        "Project",
					Values: map[string]*inventory.AssetUrlBranch{
						"*": nil,
					},
				},
			},
		},
	},
}

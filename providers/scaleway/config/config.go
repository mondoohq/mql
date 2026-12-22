// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/scaleway/connection"
	"go.mondoo.com/mql/providers/scaleway/provider"
)

var Config = plugin.Provider{
	Name: "scaleway",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "scaleway",
	ID:      "go.mondoo.com/mql/providers/scaleway",
	Version: "14.1.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "scaleway",
			Use:   "scaleway",
			Short: "a Scaleway organization",
			Long: fmt.Sprintf(`
Use the scaleway provider to query the organization, projects, IAM users,
API keys, applications, groups and policies, the Instance servers, security
groups, flexible IPs, volumes and snapshots, the Object Storage buckets, the
Container Registry namespaces and images, the VPCs, Private Networks and
Public Gateways, the Kubernetes Kapsule clusters and pools, the Load Balancers
with their frontends, backends and certificates, and the managed databases
(Database instances and Redis clusters) of a Scaleway organization.

Authenticate with a Scaleway API key (access key and secret key):

  cnspec shell scaleway --access-key SCW... --secret-key <secret>

You can also set the %s and %s environment variables, or
log in with the Scaleway CLI (scw init): without a key, the provider reads the
active profile of the CLI's config file (~/.config/scw/config.yaml, or
SCW_CONFIG_PATH). Select another profile with --profile or SCW_PROFILE. The
organization is read from --organization-id or %s, and
otherwise from the bearer of the API key. Restrict the zones and regions
queried with --zones fr-par-1,nl-ams-1 and --regions fr-par,nl-ams.
`, connection.SCW_ACCESS_KEY_VAR, connection.SCW_SECRET_KEY_VAR, connection.SCW_ORGANIZATION_ID_VAR),
			MinArgs:   0,
			MaxArgs:   0,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_ACCESS_KEY,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Scaleway access key (env: SCW_ACCESS_KEY)",
				},
				{
					Long:    connection.OPTION_SECRET_KEY,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Scaleway secret key (env: SCW_SECRET_KEY)",
				},
				{
					Long:    connection.OPTION_ORGANIZATION_ID,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Scaleway organization ID (env: SCW_DEFAULT_ORGANIZATION_ID)",
				},
				{
					Long:    connection.OPTION_PROJECT_ID,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Default Scaleway project ID (env: SCW_DEFAULT_PROJECT_ID)",
				},
				{
					Long:    connection.OPTION_PROFILE,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Scaleway CLI profile to read the API key and defaults from (env: SCW_PROFILE)",
				},
				{
					Long: connection.OPTION_ZONES,
					Type: plugin.FlagType_List,
					Desc: "Restrict the zones queried, for example fr-par-1,nl-ams-1 (env: SCW_ZONES)",
				},
				{
					Long: connection.OPTION_REGIONS,
					Type: plugin.FlagType_List,
					Desc: "Restrict the regions queried, for example fr-par,nl-ams (env: SCW_REGIONS)",
				},
			},
		},
	},
}

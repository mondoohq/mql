// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudfoundry/connection"
	"go.mondoo.com/mql/providers/cloudfoundry/provider"
)

var Config = plugin.Provider{
	Name: "cloudfoundry",
	// The foundation is the one kind of asset this provider hands out (ADR 031).
	Root:    "cloudfoundry",
	ID:      "go.mondoo.com/mql/providers/cloudfoundry",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "cloudfoundry",
			Use:   "cloudfoundry API_URL",
			Short: "a Cloud Foundry foundation",
			Long: `Use the cloudfoundry provider to query the organizations, spaces, apps, routes, domains, service instances, buildpacks and roles of a Cloud Foundry foundation through its Cloud Controller API (v3).

Examples:
  cnspec shell cloudfoundry https://api.sys.example.com --client-id <client_id> --client-secret <client_secret>
  cnspec scan cloudfoundry api.sys.example.com --token "$(cf oauth-token)"

Notes:
  Log in with a UAA client (client credentials grant), or with an access token.
  CLOUDFOUNDRY_CLIENT_ID and CLOUDFOUNDRY_CLIENT_SECRET, or CLOUDFOUNDRY_TOKEN, set them as well.
  A token is used as it is and not renewed, so it suits a short scan. The roles of the
  login decide what a scan sees: orgs and spaces outside them are left out without an error.
  The provider only sends GET requests to the Cloud Controller.
`,
			Discovery: []string{},
			MinArgs:   1,
			MaxArgs:   1,
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Cloud Foundry access token, as `cf oauth-token` prints it (defaults to CLOUDFOUNDRY_TOKEN)",
				},
				{
					Long:    "client-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "ID of the UAA client to log in with (defaults to CLOUDFOUNDRY_CLIENT_ID)",
				},
				{
					Long:    "client-secret",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Secret of the UAA client (defaults to CLOUDFOUNDRY_CLIENT_SECRET)",
				},
				{
					Long:        "insecure",
					Short:       "k",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Skip TLS certificate verification",
					ConfigEntry: "-",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

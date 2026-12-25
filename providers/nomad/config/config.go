// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers/nomad/connection"
	"go.mondoo.com/mql/providers/nomad/provider"
)

var Config = plugin.Provider{
	Name: "nomad",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "nomad",
	ID:      "go.mondoo.com/mql/providers/nomad",
	Version: "14.1.0",
	Requires: []plugin.ProviderDep{
		// Every root carries `asset`, which core owns (ADR 042).
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	// Preview: verified against HTTP fixtures built from the Nomad API
	// documentation, not yet against a running cluster.
	Maturity:        resources.MaturityPreview,
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "nomad",
			Use:   "nomad [ADDRESS]",
			Short: "a HashiCorp Nomad cluster",
			Long: `Use the nomad provider to query a HashiCorp Nomad cluster: the security
configuration of the agent (ACLs, TLS, gossip encryption), its servers and
regions, ACL policies, roles, tokens, auth methods and binding rules,
namespaces, node pools, jobs with their task groups and tasks, client nodes and
their drivers, and the Sentinel policies of Nomad Enterprise.

The provider only reads. It never returns the secret ID of a token.

The address is a positional argument. It may be a bare host, host:port or a
full URL; http and port 4646 are assumed when not given.

Examples:
  cnspec shell nomad https://nomad.example.com:4646 --token <token>
  cnspec scan nomad nomad.example.com --token <token> --ca-cert ca.pem
  cnspec scan nomad https://nomad.example.com:4646 --client-cert cli.pem --client-key cli-key.pem
  cnspec scan nomad https://nomad.example.com:4646 --region eu --namespace team-a

The address, token, region, namespace and TLS settings can also come from the
environment variables of the Nomad CLI:

  NOMAD_ADDR, NOMAD_TOKEN, NOMAD_REGION, NOMAD_NAMESPACE, NOMAD_CACERT,
  NOMAD_CLIENT_CERT, NOMAD_CLIENT_KEY, NOMAD_TLS_SERVER_NAME, NOMAD_SKIP_VERIFY
`,
			MinArgs:   0,
			MaxArgs:   1,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long: "token",
					Type: plugin.FlagType_String,
					Desc: "Nomad ACL token (env: NOMAD_TOKEN)",
				},
				{
					Long: "region",
					Type: plugin.FlagType_String,
					Desc: "Region to query, if not the region of the agent (env: NOMAD_REGION)",
				},
				{
					Long: "namespace",
					Type: plugin.FlagType_String,
					Desc: "Namespace to limit the jobs to, if not all (env: NOMAD_NAMESPACE)",
				},
				{
					Long: "ca-cert",
					Type: plugin.FlagType_String,
					Desc: "Path of a PEM file with the CA that signed the agent certificate (env: NOMAD_CACERT)",
				},
				{
					Long: "client-cert",
					Type: plugin.FlagType_String,
					Desc: "Path of a PEM client certificate, for agents that verify HTTPS clients (env: NOMAD_CLIENT_CERT)",
				},
				{
					Long: "client-key",
					Type: plugin.FlagType_String,
					Desc: "Path of the PEM private key of the client certificate (env: NOMAD_CLIENT_KEY)",
				},
				{
					Long: "tls-server-name",
					Type: plugin.FlagType_String,
					Desc: "Server name to verify the agent certificate against (env: NOMAD_TLS_SERVER_NAME)",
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
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=nomad"},
			Key:          "cluster",
			Title:        "Cluster",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": nil,
			},
		},
	},
}

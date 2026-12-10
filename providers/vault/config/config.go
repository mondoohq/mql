// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/providers/vault/provider"
)

var Config = plugin.Provider{
	Name: "vault",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "vault",
	ID:      "go.mondoo.com/mql/providers/vault",
	Version: "14.1.1",
	Requires: []plugin.ProviderDep{
		// Every root carries `asset`, which core owns (ADR 042).
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		// Certificates are handed to the shared certificate resources.
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
	// Preview: verified against Vault 2.2.2 and 1.15.6 and OpenBao 2.7.3
	// (ADR-202611302147, decision 10).
	Maturity:        resources.MaturityPreview,
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "vault",
			Use:   "vault ADDRESS",
			Short: "a HashiCorp Vault cluster",
			Long: `Use the vault provider to query a HashiCorp Vault cluster: seal and cluster
state, secrets engines, auth methods, audit devices, policies, and the
certificate authorities, roles and certificates of its PKI secrets engines.

The provider only reads. It returns no secret values.

The address is a positional argument. It may be a bare host, host:port or a
full URL; https is assumed when no scheme is given.

Examples:
  cnspec shell vault https://vault.example.com:8200 --token <token>
  cnspec scan vault vault.example.com:8200 --token <token> --ca-cert ca.pem
  cnspec scan vault https://vault.example.com --token <token> --namespace team-a

Instead of a token, the provider can log in with an auth method. It revokes the
token of that login when the scan ends:

  cnspec scan vault vault.example.com --auth-method approle --role-id <id> --secret-id <id>
  cnspec scan vault vault.example.com --auth-method kubernetes --role mql
  cnspec scan vault vault.example.com --auth-method jwt --role ci --jwt-file token.jwt

The address, token, namespace and CA certificate can also come from the
environment variables of the Vault CLI:

  VAULT_ADDR, VAULT_TOKEN, VAULT_NAMESPACE, VAULT_CACERT, VAULT_SKIP_VERIFY
`,
			MinArgs:   0,
			MaxArgs:   1,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long: "token",
					Type: plugin.FlagType_String,
					Desc: "Vault token (env: VAULT_TOKEN)",
				},
				{
					Long: "namespace",
					Type: plugin.FlagType_String,
					Desc: "Vault Enterprise namespace (env: VAULT_NAMESPACE)",
				},
				{
					Long: "ca-cert",
					Type: plugin.FlagType_String,
					Desc: "Path of a PEM file with the CA that signed the server certificate (env: VAULT_CACERT)",
				},
				{
					Long: "auth-method",
					Type: plugin.FlagType_String,
					Desc: "Log in with an auth method instead of a token: approle, kubernetes or jwt",
				},
				{
					Long: "auth-mount",
					Type: plugin.FlagType_String,
					Desc: "Path the auth method is mounted at, if not its name (auth/<path>)",
				},
				{
					Long: "role-id",
					Type: plugin.FlagType_String,
					Desc: "AppRole role ID",
				},
				{
					Long: "secret-id",
					Type: plugin.FlagType_String,
					Desc: "AppRole secret ID",
				},
				{
					Long: "role",
					Type: plugin.FlagType_String,
					Desc: "Role to log in with, for the kubernetes and jwt auth methods",
				},
				{
					Long: "jwt-file",
					Type: plugin.FlagType_String,
					Desc: "File with the JWT to log in with (kubernetes default: the service account token of the pod)",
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
			PathSegments: []string{"technology=saas", "provider=vault"},
			Key:          "cluster",
			Title:        "Cluster",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": nil,
			},
		},
	},
}

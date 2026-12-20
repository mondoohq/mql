// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/akeyless/connection"
	"go.mondoo.com/mql/providers/akeyless/provider"
)

var Config = plugin.Provider{
	Name: "akeyless",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "akeyless",
	ID:      "go.mondoo.com/mql/providers/akeyless",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "akeyless",
			Use:   "akeyless",
			Short: "an Akeyless account",
			Long: `Use the akeyless provider to query the security posture of an Akeyless account:
account settings, auth methods, roles and their rules, targets, items and gateways.
Only metadata is read; secret values never leave Akeyless.

Examples:
  cnspec shell akeyless --access-id <access_id> --access-key <access_key>
  cnspec scan akeyless --token <token>
  cnspec scan akeyless --access-id <access_id> --access-key <access_key> --gateway-url https://gateway.example.com:8081
  cnspec scan akeyless --access-type jwt --access-id <access_id> --identity-token-file /path/to/oidc-token
  cnspec scan akeyless --access-type k8s --access-id <access_id> --k8s-auth-config-name <name> --gateway-url https://gateway.example.com:8081

Notes:
  If you set the AKEYLESS_ACCESS_ID and AKEYLESS_ACCESS_KEY environment variables, or
  AKEYLESS_TOKEN, you can omit the credential flags. AKEYLESS_GATEWAY_URL sets the API
  address; the default is https://api.akeyless.io.

  With --access-type jwt or k8s the provider authenticates with a short-lived identity
  token (an OIDC token from a CI job, a Kubernetes service account token) instead of an
  access key, and authenticates again when the Akeyless token expires.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_ACCESS_ID,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Akeyless access ID of an API key auth method",
				},
				{
					Long:    connection.OPTION_ACCESS_KEY,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Akeyless access key of the API key auth method",
				},
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Akeyless token, used instead of an access ID and access key",
				},
				{
					Long:    connection.OPTION_ACCESS_TYPE,
					Type:    plugin.FlagType_String,
					Default: connection.AccessTypeAccessKey,
					Desc:    "How to authenticate: access_key (access ID and access key, or a token), jwt (OAuth2.0/JWT auth method with --identity-token-file) or k8s (Kubernetes auth method through a gateway)",
				},
				{
					Long:    connection.OPTION_IDENTITY_TOKEN_FILE,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path to the identity token file: the OIDC token for --access-type jwt, or the service account token for --access-type k8s (default " + connection.DefaultK8sServiceAccountTokenFile + ")",
				},
				{
					Long:    connection.OPTION_K8S_AUTH_CONFIG_NAME,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Name of the gateway's Kubernetes auth config, for --access-type k8s",
				},
				{
					Long:    connection.OPTION_GATEWAY_URL,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Akeyless API address, for example a gateway at https://gateway.example.com:8081 (default https://api.akeyless.io)",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
	"go.mondoo.com/mql/providers/ovhcloud/provider"
)

var Config = plugin.Provider{
	Name: "ovhcloud",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "ovhcloud",
	ID:      "go.mondoo.com/mql/providers/ovhcloud",
	Version: "14.0.2",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:    "ovhcloud",
			Use:     "ovhcloud",
			Short:   "an OVHcloud account",
			Aliases: []string{"ovh"},
			Long: `Use the ovhcloud provider to query the configuration and security posture of an OVHcloud account: account security settings, IAM, Public Cloud projects, domains, DNS zones and dedicated servers.

Authenticate with an application key, application secret and consumer key,
with an OAuth2 service account (client id and client secret), or with an OAuth2
access token. Read-only (GET) access is enough.

Examples:
  cnspec shell ovhcloud --application-key <key> --application-secret <secret> --consumer-key <consumer_key>
  cnspec scan ovhcloud --client-id <client_id> --client-secret <client_secret> --endpoint ovh-ca

Notes:
  If you set the OVH_APPLICATION_KEY, OVH_APPLICATION_SECRET and OVH_CONSUMER_KEY
  (or OVH_CLIENT_ID and OVH_CLIENT_SECRET, or OVH_ACCESS_TOKEN) and OVH_ENDPOINT environment
  variables, you can omit the flags. Without flags or variables, ~/.ovh.conf is read.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OptionEndpoint,
					Type:    plugin.FlagType_String,
					Default: connection.DefaultEndpoint,
					Desc:    "OVHcloud API endpoint: ovh-eu, ovh-ca or ovh-us",
				},
				{
					Long:    connection.OptionApplicationKey,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Application key for application key authentication",
				},
				{
					Long:        connection.CredApplicationSecret,
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Application secret for application key authentication",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:        connection.CredConsumerKey,
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Consumer key for application key authentication",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:    connection.OptionClientID,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "OAuth2 client id of a service account",
				},
				{
					Long:        connection.CredClientSecret,
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "OAuth2 client secret of a service account",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:        connection.CredAccessToken,
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "OAuth2 access token, sent as a bearer token and not refreshed",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=ovhcloud"},
			Key:          "account",
			Title:        "Account",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": nil,
			},
		},
	},
}

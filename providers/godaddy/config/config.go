// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/godaddy/connection"
	"go.mondoo.com/mql/providers/godaddy/provider"
)

var Config = plugin.Provider{
	Name: "godaddy",
	// The account is the only asset this provider hands out (ADR 031).
	Root:    "godaddy",
	ID:      "go.mondoo.com/mql/providers/godaddy",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "godaddy",
			Use:   "godaddy",
			Short: "a GoDaddy account",
			Long: `Use the godaddy provider to query the domains in a GoDaddy account: registration status, expiration and auto-renewal, transfer locks, privacy, name servers, DNSSEC, forwarding, and DNS records.

Examples:
  cnspec shell godaddy --api-key <key> --api-secret <secret>
  cnspec scan godaddy --api-key <key> --api-secret <secret> --shopper-id <shopper_id>
  cnspec shell godaddy --token <personal_access_token> --shopper-id <shopper_id>
  cnspec shell godaddy --ote --api-key <ote_key> --api-secret <ote_secret>

Notes:
  If you set the GODADDY_API_KEY and GODADDY_API_SECRET environment variables, you can omit the api-key and api-secret flags. GODADDY_TOKEN replaces --token.
  A personal access token needs the domains.domain:read scope.
  GODADDY_SHOPPER_ID replaces --shopper-id. The shopper id identifies the account and is needed for shopper details, DNSSEC, and forwarding.
  GoDaddy grants production Domains API access only to accounts that meet its access requirements; other keys are refused with an access-denied error.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OptionAPIKey,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "GoDaddy API key (env: GODADDY_API_KEY)",
				},
				{
					Long:    connection.OptionAPISecret,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "GoDaddy API secret (env: GODADDY_API_SECRET)",
					Option:  plugin.FlagOption_Password,
				},
				{
					Long:    connection.OptionToken,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "GoDaddy personal access token, used instead of the API key and secret (env: GODADDY_TOKEN)",
					Option:  plugin.FlagOption_Password,
				},
				{
					Long:    connection.OptionShopperID,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "GoDaddy shopper id (customer number) of the account the key belongs to (env: GODADDY_SHOPPER_ID)",
				},
				{
					Long:    connection.OptionOTE,
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Use the GoDaddy OTE (test) environment instead of production (env: GODADDY_OTE)",
				},
			},
		},
	},
}

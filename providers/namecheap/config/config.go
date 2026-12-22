// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/namecheap/connection"
	"go.mondoo.com/mql/providers/namecheap/provider"
)

var Config = plugin.Provider{
	Name: "namecheap",
	// The account is the only asset this provider hands out (ADR 031).
	Root:    "namecheap",
	ID:      "go.mondoo.com/mql/providers/namecheap",
	Version: "14.0.2",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "namecheap",
			Use:   "namecheap",
			Short: "a Namecheap account",
			Long: `Use the namecheap provider to query the domains and SSL certificates in a Namecheap account: expiration and auto-renewal, registrar lock, domain privacy, name servers, DNS host records, email forwarding, inbound transfers, and certificate expiry.

Examples:
  cnspec shell namecheap --api-user <user> --api-key <key> --client-ip <whitelisted_ipv4>
  cnspec scan namecheap --api-user <user> --api-key <key> --client-ip <whitelisted_ipv4>
  cnspec shell namecheap --sandbox --api-user <sandbox_user> --api-key <sandbox_key> --client-ip <whitelisted_ipv4>

Notes:
  If you set the NAMECHEAP_API_USER, NAMECHEAP_API_KEY, and NAMECHEAP_CLIENT_IP environment variables, you can omit the matching flags. NAMECHEAP_USERNAME replaces --username, and NAMECHEAP_SANDBOX=true replaces --sandbox.
  Namecheap refuses every call whose client IP is not whitelisted for the API user. Enable API access and whitelist the IPv4 address under Profile > Tools > Namecheap API Access.
  --username defaults to the API user, which is the account owner in most setups.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OptionAPIUser,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Namecheap API user (env: NAMECHEAP_API_USER)",
				},
				{
					Long:    connection.OptionAPIKey,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Namecheap API key (env: NAMECHEAP_API_KEY)",
					Option:  plugin.FlagOption_Password,
				},
				{
					Long:    connection.OptionUsername,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Namecheap account the commands run on, defaults to the API user (env: NAMECHEAP_USERNAME)",
				},
				{
					Long:    connection.OptionClientIP,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "IPv4 address the API calls come from, whitelisted for the API user (env: NAMECHEAP_CLIENT_IP)",
				},
				{
					Long:    connection.OptionSandbox,
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Use the Namecheap sandbox (api.sandbox.namecheap.com) instead of production (env: NAMECHEAP_SANDBOX)",
				},
			},
		},
	},
}

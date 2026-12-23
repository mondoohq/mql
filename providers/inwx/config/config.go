// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/inwx/connection"
	"go.mondoo.com/mql/providers/inwx/provider"
)

var Config = plugin.Provider{
	Name: "inwx",
	// The account is the only asset this provider hands out (ADR 031).
	Root:    "inwx",
	ID:      "go.mondoo.com/mql/providers/inwx",
	Version: "14.0.2",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "inwx",
			Use:   "inwx",
			Short: "an INWX account",
			Long: `Use the inwx provider to query an INWX account: two-factor authentication of the account and its sub-accounts, and the domains with their expiration, renewal mode, transfer lock, WHOIS protection, name servers, DNSSEC, contacts, and the DNS records of zones hosted on INWX name servers.

Examples:
  cnspec shell inwx --user <username> --password <password>
  cnspec scan inwx --user <username> --password <password> --shared-secret <2fa_shared_secret>
  cnspec shell inwx --ote --user <ote_username> --password <ote_password>

Notes:
  If you set the INWX_USERNAME and INWX_PASSWORD environment variables, you can omit the user and password flags. INWX_SHARED_SECRET replaces --shared-secret.
  An account with two-factor authentication needs the shared secret of its authenticator app (the base32 key shown when two-factor authentication is set up). The provider computes the TAN from it at login.
  Use a dedicated sub-account for the API where possible.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OptionUser,
					Short:   "u",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "INWX username (env: INWX_USERNAME)",
				},
				{
					Long:    connection.OptionPassword,
					Short:   "p",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "INWX password (env: INWX_PASSWORD)",
					Option:  plugin.FlagOption_Password,
				},
				{
					Long:        connection.OptionSharedSecret,
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Shared secret of the account's two-factor authenticator, for accounts with two-factor authentication (env: INWX_SHARED_SECRET)",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:    connection.OptionOTE,
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Use the INWX OTE (test) environment instead of production (env: INWX_OTE)",
				},
			},
		},
	},
}

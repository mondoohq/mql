// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/onepassword/connection"
	"go.mondoo.com/mql/providers/onepassword/provider"
)

var Config = plugin.Provider{
	Name: "onepassword",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "onepassword",
	ID:      "go.mondoo.com/mql/providers/onepassword",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "onepassword",
			Use:   "onepassword",
			Short: "a 1Password Business account",
			Long: `
Use the onepassword provider to query the access posture of a 1Password
Business or Enterprise account: vaults and item metadata, users, groups,
sign-in attempts and item usage. It never reads item fields, values, files
or other secrets.

Each part of the account is served by its own 1Password API. Configure one
or more of them:

  1Password Connect (vaults, item metadata):
    --connect-host https://connect.example.com --connect-token TOKEN
    (or OP_CONNECT_HOST, OP_CONNECT_TOKEN)

  An OAuth application for the Users API (scope users.view) and the
  Events API (scope audit-events.view):
    --client-id ID --client-secret SECRET --account ACCOUNT_ID
    (or OP_CLIENT_ID, OP_CLIENT_SECRET, OP_ACCOUNT_ID; --api-url or
    OP_API_URL for accounts outside 1Password.com)

  Provisioning (SCIM) for users and groups:
    --scim-url https://provisioning.1password.com/scim/v2 --scim-token TOKEN
    (or OP_SCIM_URL, OP_SCIM_TOKEN)

Examples:
  mql shell onepassword --client-id ID --client-secret SECRET --account ACCOUNT_ID
  mql shell onepassword --connect-host https://connect.example.com --connect-token TOKEN
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{Long: connection.OPTION_CONNECT_HOST, Type: plugin.FlagType_String, Desc: "URL of the 1Password Connect server"},
				{Long: connection.OPTION_CONNECT_TOKEN, Type: plugin.FlagType_String, Desc: "1Password Connect access token"},
				{Long: connection.OPTION_CLIENT_ID, Type: plugin.FlagType_String, Desc: "Client ID of a 1Password OAuth application for the Users and Events APIs"},
				{Long: connection.OPTION_CLIENT_SECRET, Type: plugin.FlagType_String, Desc: "Client secret of the 1Password OAuth application"},
				{Long: connection.OPTION_ACCOUNT, Type: plugin.FlagType_String, Desc: "1Password account ID, required by the Users API"},
				{Long: connection.OPTION_API_URL, Type: plugin.FlagType_String, Desc: "Users and Events API server (default https://api.1password.com)"},
				{Long: connection.OPTION_SCIM_URL, Type: plugin.FlagType_String, Desc: "SCIM base URL of 1Password provisioning or a SCIM bridge"},
				{Long: connection.OPTION_SCIM_TOKEN, Type: plugin.FlagType_String, Desc: "Bearer token for 1Password provisioning"},
				{Long: connection.OPTION_EVENTS_DAYS, Type: plugin.FlagType_Int, Desc: "Days of audit events to read, 1 to 120 (default 30)"},
			},
		},
	},
	Platforms: connection.Platforms,
}

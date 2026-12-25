// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dropbox/connection"
	"go.mondoo.com/mql/providers/dropbox/provider"
)

var Config = plugin.Provider{
	Name: "dropbox",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "dropbox",
	ID:      "go.mondoo.com/mql/providers/dropbox",
	Version: "14.2.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "dropbox",
			Use:   "dropbox",
			Short: "a Dropbox Business team",
			Long: fmt.Sprintf(`
Use the dropbox provider to query the members, groups, linked devices, and
linked third-party apps of a Dropbox Business team.

Authentication uses a Dropbox app with team-level (not per-user) scoped
access. Dropbox issues short-lived access tokens, so for a scan that runs
unattended, pass the app's refresh token and the app key and secret, and the
provider fetches and refreshes access tokens itself:

  cnspec shell dropbox --refresh-token <refresh-token> --app-key <key> --app-secret <secret>

Leave out --app-secret for a refresh token obtained with PKCE. A team access
token alone also works, until it expires:

  cnspec shell dropbox --token <team-scoped-access-token>

You can also use the environment variables '%s', '%s',
'%s', and '%s'.
`,
				connection.DROPBOX_TEAM_TOKEN_VAR,
				connection.DROPBOX_REFRESH_TOKEN_VAR,
				connection.DROPBOX_APP_KEY_VAR,
				connection.DROPBOX_APP_SECRET_VAR,
			),
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Dropbox Business team access token",
				},
				{
					Long:        connection.OPTION_REFRESH_TOKEN,
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Dropbox refresh token of a team-scoped app, used to fetch short-lived access tokens",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:    connection.OPTION_APP_KEY,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Key of the Dropbox app the refresh token was issued to",
				},
				{
					Long:        connection.OPTION_APP_SECRET,
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Secret of the Dropbox app the refresh token was issued to (not needed for a PKCE grant)",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

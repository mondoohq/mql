// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/duo/connection"
	"go.mondoo.com/mql/providers/duo/provider"
)

var Config = plugin.Provider{
	Name:    "duo",
	ID:      "go.mondoo.com/mql/providers/duo",
	Version: "14.0.2",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root: "duo",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "14.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "duo",
			Use:   "duo",
			Short: "a Cisco Duo account",
			Long: fmt.Sprintf(`
Use the duo provider to query the security posture of a Cisco Duo account
through the Duo Admin API: account settings, policies, administrators,
administrative units, users, groups, phones, hardware tokens, integrations,
and recent authentication and administrator logs. It never reads an
integration's secret key.

Authentication uses an Admin API application's integration key, secret key
and API hostname. Requests are HMAC-signed:

  mql shell duo --api-hostname api-xxxxxxxx.duosecurity.com --integration-key DIXXXXXXXXXXXXXXXXXX --secret-key <secret>

You can also use the environment variables '%s', '%s' and '%s'
to provide the connection details.
`,
				connection.DUO_API_HOSTNAME_VAR,
				connection.DUO_INTEGRATION_KEY_VAR,
				connection.DUO_SECRET_KEY_VAR,
			),
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_API_HOSTNAME,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Duo Admin API hostname (e.g. api-xxxxxxxx.duosecurity.com)",
				},
				{
					Long:    connection.OPTION_INTEGRATION_KEY,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Duo Admin API integration key",
				},
				{
					Long:    connection.OPTION_SECRET_KEY,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Duo Admin API secret key",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

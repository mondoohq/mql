// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/launchdarkly/connection"
	"go.mondoo.com/mql/providers/launchdarkly/provider"
)

var Config = plugin.Provider{
	Name:    "launchdarkly",
	ID:      "go.mondoo.com/mql/providers/launchdarkly",
	Version: "14.0.2",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root: "launchdarkly",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "14.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "launchdarkly",
			Use:   "launchdarkly",
			Short: "a LaunchDarkly account",
			Long: fmt.Sprintf(`
Use the launchdarkly provider to query the security posture and configuration
of a LaunchDarkly account: members, teams, custom roles, access token
metadata, projects and environments, feature flag summaries, Relay Proxy
configurations, webhooks, the IP allowlist and the recent audit log.

Authenticate with a LaunchDarkly API access token. A token with the Reader
role reads most of the account; the Admin role also lists the personal
access tokens of every member:

  mql shell launchdarkly --token <access_token>

For the federal or EU instance, pass its address:

  mql shell launchdarkly --token <access_token> --api-host https://app.eu.launchdarkly.com

You can also use the environment variables '%s' and '%s'.
`,
				connection.ACCESS_TOKEN_VAR,
				connection.API_HOST_VAR,
			),
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "LaunchDarkly API access token",
				},
				{
					Long:    connection.OPTION_API_HOST,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "LaunchDarkly instance URL, for the federal or EU instance (default " + connection.DefaultAPIHost + ")",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

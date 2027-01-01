// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/linode/connection"
	"go.mondoo.com/mql/providers/linode/provider"
)

var Config = plugin.Provider{
	Name: "linode",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "linode",
	ID:      "go.mondoo.com/mql/providers/linode",
	Version: "14.3.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "linode",
			Use:   "linode",
			Short: "a Linode (Akamai Cloud Computing) account",
			Long: fmt.Sprintf(`
Use the linode provider to query the account settings, users, access tokens,
instances, Cloud Firewalls, LKE clusters, NodeBalancers, Object Storage,
volumes, managed databases, domains, and events of a Linode (Akamai Cloud
Computing) account.

Authenticate with a personal access token. Read-only scopes are enough:

  cnspec shell linode --token <personal-access-token>

Without the token flag, the provider reads %s, then %s, then the token
that linode-cli stored with 'linode-cli configure'. To use a linode-cli user
other than the default one, pass --%s:

  cnspec shell linode --%s <user>
`, connection.LINODE_TOKEN_VAR, connection.LINODE_CLI_TOKEN_VAR, connection.OPTION_AS_USER, connection.OPTION_AS_USER),
			MinArgs:   0,
			MaxArgs:   0,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Linode personal access token (env: LINODE_TOKEN or LINODE_CLI_TOKEN)",
				},
				{
					Long:    connection.OPTION_AS_USER,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "linode-cli user whose stored token to use when no token is given",
				},
			},
		},
	},
}

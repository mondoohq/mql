// Copyright Mondoo, Inc. 2024, 2026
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
	Version: "14.0.0",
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
volumes, domains, and events of a Linode (Akamai Cloud Computing) account.

Authenticate with a personal access token. Read-only scopes are enough:

  cnspec shell linode --token <personal-access-token>

You can also pass the token via the %s environment variable.
`, connection.LINODE_TOKEN_VAR),
			MinArgs:   0,
			MaxArgs:   0,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Linode personal access token (env: LINODE_TOKEN)",
				},
			},
		},
	},
}

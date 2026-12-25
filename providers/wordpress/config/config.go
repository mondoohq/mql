// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/wordpress/connection"
	"go.mondoo.com/mql/providers/wordpress/provider"
)

var Config = plugin.Provider{
	Name: "wordpress",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "wordpress",
	ID:      "go.mondoo.com/mql/providers/wordpress",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "wordpress",
			Use:   "wordpress",
			Short: "a WordPress site",
			Long: `Use the wordpress provider to query the configuration of a WordPress site: wp-config.php constants, site settings, the PHP runtime and a summary of its users.

The provider reads recorded data only. Run it against a recording:
  mql run wordpress --use-recording <recording.json> -c "wordpress { version config { debug disallowFileEdit } }"
`,
			Discovery: []string{},
			Flags:     []plugin.Flag{},
		},
	},
}

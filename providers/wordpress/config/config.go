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
	Version: "14.1.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "wordpress",
			Use:   "wordpress [URL]",
			Short: "a WordPress site",
			Long: `Use the wordpress provider to query the security configuration of a WordPress site: wp-config.php constants, site settings, the PHP runtime and a summary of its users.

Query a live site through the WordPress REST API, as an administrator with an application password:

  export WORDPRESS_USER=alice
  export WORDPRESS_APPLICATION_PASSWORD="abcd efgh ijkl mnop qrst uvwx"
  mql shell wordpress https://www.example.com

Over the API the provider reads the site and home addresses, the core and PHP versions, the environment type, registration, XML-RPC, application passwords, plugins, themes and administrators. Without credentials it reads only what any visitor can. WordPress keeps wp-config.php constants and php.ini settings out of its API, so those fields report an error on a live site.

Run on the server itself, --path also reads what the API does not serve from the site's files: the constants of wp-config.php and the PHP configuration.

  mql shell wordpress https://www.example.com --path /var/www/html

A recording made inside the site carries every field:

  mql run wordpress --use-recording recording.json -c "wordpress { version debugEnabled fileEditorEnabled }"
`,
			MinArgs:   0,
			MaxArgs:   1,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "user",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "WordPress administrator login (defaults to $WORDPRESS_USER)",
				},
				{
					Long:    "application-password",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Application password of that user (defaults to $WORDPRESS_APPLICATION_PASSWORD)",
				},
				{
					Long:    connection.OptionInsecure,
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Skip TLS certificate verification, for lab sites only",
				},
				{
					Long:    connection.OptionPath,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "WordPress directory on this machine; also reads wp-config.php and the PHP configuration here",
				},
			},
		},
	},
}

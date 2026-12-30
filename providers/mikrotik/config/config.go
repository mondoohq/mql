// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mikrotik/provider"
)

var Config = plugin.Provider{
	Name: "mikrotik",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "mikrotik",
	ID:      "go.mondoo.com/mql/providers/mikrotik",
	Version: "14.5.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       provider.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:    "mikrotik",
			Use:     "mikrotik user@host [flags]",
			Short:   "a MikroTik RouterOS device",
			MinArgs: 1,
			MaxArgs: 1,
			Long: `Use the mikrotik provider to query MikroTik RouterOS devices through the
RouterOS API.

The provider connects to the api-ssl service (port 8729), which encrypts the
session. The service needs a certificate assigned on the device. The plaintext
API (port 8728) sends the password unencrypted and is used only with
--plaintext.

Examples:
  cnspec scan mikrotik admin@192.168.88.1 --ask-pass
  cnspec scan mikrotik admin@192.168.88.1 --ask-pass --insecure
  cnspec shell mikrotik admin@router.example.com --port 18729 --ask-pass
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "password",
					Short:   "p",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Password for the RouterOS user",
				},
				{
					Long:        "ask-pass",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Prompt for the connection password",
					ConfigEntry: "-",
				},
				{
					Long:    "port",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "RouterOS API port (default 8729, or 8728 with --plaintext)",
				},
				{
					Long:        "tls",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Connect using the RouterOS API-SSL service, which is the transport used when neither --tls nor --plaintext is set",
					ConfigEntry: "-",
				},
				{
					Long:        "plaintext",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Connect using the unencrypted RouterOS API service (sends the password in clear text)",
					ConfigEntry: "-",
				},
				{
					Long:        "insecure",
					Short:       "k",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Skip TLS certificate verification",
					ConfigEntry: "-",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=network", "category=mikrotik"},
			Key:          "kind",
			Title:        "MikroTik Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"device": {
					Key:   "host",
					Title: "MikroTik Host",
				},
			},
		},
	},
}

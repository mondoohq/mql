// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vcd/provider"
)

var Config = plugin.Provider{
	Name: "vcd",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "vcd",
	ID:      "go.mondoo.com/mql/providers/vcd",
	Version: "14.2.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.ConnectionType},
	Platforms:       provider.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "vcd",
			Use:   "vcd [--user <user>] [--host <host>] [--organization <organization>] [--ask-pass] [--password <password>] [--insecure]",
			Short: "a VMware Cloud Director installation",
			Long: `Use the vcd provider to query resources in a VMware Cloud Director environment. The VMware Cloud Director platform facilitates the operation and management of virtual resources within a multi-tenant cloud environment.

Examples:
  cnspec shell vcd --user <USER-NAME> --host <HOST-NAME> --ask-pass
  cnspec scan vcd --user <USER-NAME> --host <HOST-NAME> --password <PASSWORD>

Use --insecure (-k) to skip TLS verification for instances with self-signed
certificates:
  cnspec scan vcd --user <USER-NAME> --host <HOST-NAME> --ask-pass --insecure

Notes:
  The environment variables of VMware's Terraform provider stand in for
  missing flags: VCD_URL (--host), VCD_USER (--user), VCD_PASSWORD
  (--password), VCD_SYS_ORG or VCD_ORG (--organization) and
  VCD_ALLOW_UNVERIFIED_SSL (--insecure).
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "user",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "VMware Cloud Director username for authentication (or set VCD_USER)",
				},
				{
					Long:    "host",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "VMware Cloud Director hostname (e.g., vcd.example.com, or set VCD_URL)",
				},
				{
					Long:    "organization",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "VMware Cloud Director organization name to connect to (or set VCD_SYS_ORG or VCD_ORG)",
				},
				{
					Long:        "ask-pass",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Prompt for connection password",
					ConfigEntry: "-",
				},
				{
					Long:        "password",
					Short:       "p",
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Set the connection password (or set VCD_PASSWORD)",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:        "insecure",
					Short:       "k",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Skip TLS certificate verification (or set VCD_ALLOW_UNVERIFIED_SSL)",
					ConfigEntry: "-",
				},
			},
		},
	},
}

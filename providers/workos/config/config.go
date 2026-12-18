// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/workos/connection"
	"go.mondoo.com/mql/providers/workos/provider"
)

var Config = plugin.Provider{
	Name: "workos",
	// The provider serves one kind of asset, the WorkOS environment (ADR 031).
	Root:    "workos",
	ID:      "go.mondoo.com/mql/providers/workos",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "workos",
			Use:   "workos",
			Short: "a WorkOS environment",
			Long: `Use the workos provider to query the configuration and security posture of a WorkOS environment: organizations and their domains, SSO connections, Directory Sync directories, AuthKit users and MFA factors, organization memberships and roles, organization API keys, webhook endpoints, and audit log retention.

Examples:
  cnspec shell workos --api-key <api_key>
  cnspec scan workos --api-key <api_key>

Notes:
  If you set the WORKOS_API_KEY environment variable, you can omit the api-key flag.
  An API key belongs to one WorkOS environment; scan each environment with its own key.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "api-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "WorkOS API key (defaults to the WORKOS_API_KEY environment variable)",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

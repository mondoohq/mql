// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
	"go.mondoo.com/mql/providers/pagerduty/provider"
)

var Config = plugin.Provider{
	Name: "pagerduty",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "pagerduty",
	ID:      "go.mondoo.com/mql/providers/pagerduty",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "pagerduty",
			Use:   "pagerduty",
			Short: "a PagerDuty account",
			Long: `Use the pagerduty provider to query the configuration and access posture of a PagerDuty
account: users, teams, services, escalation policies, schedules, integrations, event
orchestrations, business services, extensions, and webhook subscriptions.

Examples:
  cnspec shell pagerduty --token <REST-API-KEY>
  cnspec scan pagerduty --token <REST-API-KEY> --region eu

Notes:
  If you set the PAGERDUTY_TOKEN environment variable, you can omit the token flag. A
  read-only REST API key is enough. Accounts in the EU service region need --region eu
  (or PAGERDUTY_REGION=eu).
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long: connection.TokenOption,
					Type: plugin.FlagType_String,
					Desc: "PagerDuty REST API key (or set PAGERDUTY_TOKEN env var)",
				},
				{
					Long:    connection.RegionOption,
					Type:    plugin.FlagType_String,
					Default: connection.RegionUS,
					Desc:    "PagerDuty service region: us or eu (or set PAGERDUTY_REGION env var)",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=pagerduty"},
			Key:          "kind",
			Title:        "Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"account": nil,
			},
		},
	},
}

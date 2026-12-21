// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/twilio/connection"
	"go.mondoo.com/mql/providers/twilio/provider"
)

var Config = plugin.Provider{
	Name: "twilio",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "twilio",
	ID:      "go.mondoo.com/mql/providers/twilio",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "twilio",
			Use:   "twilio",
			Short: "a Twilio account",
			Long: `Use the twilio provider to query the security posture of a Twilio account: subaccounts,
API keys, phone numbers and their webhooks, TwiML apps, SIP domains, messaging and
Verify services, and voice and messaging geo permissions.

Examples:
  cnspec shell twilio --account-sid <ACCOUNT_SID> --auth-token <AUTH_TOKEN>
  cnspec scan twilio --account-sid <ACCOUNT_SID> --api-key <API_KEY_SID> --api-secret <API_KEY_SECRET>

Notes:
  If you set the TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN environment variables (or
  TWILIO_API_KEY and TWILIO_API_SECRET), you can omit the flags. A Standard API key
  cannot read accounts or API keys; use the auth token or a Main API key for a full scan.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long: connection.OptionAccountSid,
					Type: plugin.FlagType_String,
					Desc: "Twilio account SID (or set TWILIO_ACCOUNT_SID)",
				},
				{
					Long: "auth-token",
					Type: plugin.FlagType_String,
					Desc: "Twilio auth token of the account (or set TWILIO_AUTH_TOKEN)",
				},
				{
					Long: connection.OptionAPIKey,
					Type: plugin.FlagType_String,
					Desc: "Twilio API key SID, used instead of the auth token (or set TWILIO_API_KEY)",
				},
				{
					Long: "api-secret",
					Type: plugin.FlagType_String,
					Desc: "Secret of the Twilio API key (or set TWILIO_API_SECRET)",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=twilio"},
			Key:          "account",
			Title:        "Account",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": nil,
			},
		},
	},
}

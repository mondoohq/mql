// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
	"go.mondoo.com/mql/providers/zendesk/provider"
)

var Config = plugin.Provider{
	Name: "zendesk",
	ID:   "go.mondoo.com/mql/providers/zendesk",
	// The account is the only kind of asset this provider hands out (ADR 031).
	Root:    "zendesk",
	Version: "14.0.1",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "zendesk",
			Use:   "zendesk",
			Short: "a Zendesk account",
			Long: `Use the zendesk provider to query the security posture of a Zendesk account: sign-in and
password policy, single sign-on, team members, roles, groups, OAuth clients and tokens,
webhooks, triggers, automations and the audit log.

Examples:
  cnspec shell zendesk --subdomain <subdomain> --email <admin_email> --token <api_token>
  cnspec scan zendesk --subdomain <subdomain> --oauth-token <access_token>

Notes:
  The flags fall back to the ZENDESK_SUBDOMAIN, ZENDESK_EMAIL, ZENDESK_API_TOKEN and
  ZENDESK_OAUTH_TOKEN environment variables. Security settings, single sign-on and OAuth
  clients can only be read by an admin.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "subdomain",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Zendesk account subdomain, as in <subdomain>.zendesk.com",
				},
				{
					Long:    "email",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Email address of the user that owns the API token",
				},
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Zendesk API token",
				},
				{
					Long:    "oauth-token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Zendesk OAuth access token, used instead of an email and API token",
				},
			},
		},
	},
}

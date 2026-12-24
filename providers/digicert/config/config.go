// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digicert/connection"
	"go.mondoo.com/mql/providers/digicert/provider"
)

var Config = plugin.Provider{
	Name: "digicert",
	// The account is the one kind of asset this provider hands out (ADR 031).
	Root:    "digicert",
	ID:      "go.mondoo.com/mql/providers/digicert",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "digicert",
			Use:   "digicert",
			Short: "a DigiCert CertCentral account",
			Long: `Use the digicert provider to query the certificate orders, certificates, domains, organizations, users and API keys of a DigiCert CertCentral account.

Examples:
  cnspec shell digicert --api-key <api_key>
  cnspec scan digicert --api-key <api_key> --region eu

Notes:
  If you set the DIGICERT_API_KEY environment variable, you can omit the api-key flag.
  An account exists on one CertCentral instance: us (www.digicert.com, the default) or
  eu (certcentral.digicert.eu). DIGICERT_REGION sets it as well.
  The provider only sends GET requests, so an API key restricted to read access is enough.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "api-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "DigiCert CertCentral API key (defaults to DIGICERT_API_KEY)",
				},
				{
					Long:    "region",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "CertCentral instance of the account: us or eu (defaults to DIGICERT_REGION, then us)",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}

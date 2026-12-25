// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ejbca/connection"
	"go.mondoo.com/mql/providers/ejbca/provider"
)

var Config = plugin.Provider{
	Name: "ejbca",
	// The instance is the one kind of asset this provider hands out (ADR 031).
	Root:    "ejbca",
	ID:      "go.mondoo.com/mql/providers/ejbca",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042). The network
	// provider builds the parsed certificates.
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "ejbca",
			Use:   "ejbca URL",
			Short: "an EJBCA certificate authority instance",
			Long: `Use the ejbca provider to query the certificate authorities, issued certificates, certificate revocation lists and certificate profiles of an EJBCA instance.

Examples:
  cnspec shell ejbca https://ca.example.com:8443 --client-cert admin.pem --client-key admin.key
  cnspec scan ejbca ca.example.com:8443 --client-cert admin.pem --client-key admin.key --ca-cert management-ca.pem

Notes:
  The provider logs in with a client certificate, as EJBCA administrators do. The roles of
  that certificate decide what a scan sees: certificates of a CA the roles do not include are
  left out without an error.
  EJBCA_CLIENT_CERT, EJBCA_CLIENT_KEY and EJBCA_CA_CERT name the files as well.
  The instance must have the REST APIs "REST Certificate Management" and "REST Certificate
  Management V2" enabled (System Configuration, Protocol Configuration). The provider only
  reads: it sends GET requests and the POST requests that EJBCA uses for a search.
`,
			Discovery: []string{},
			MinArgs:   1,
			MaxArgs:   1,
			Flags: []plugin.Flag{
				{
					Long:    "client-cert",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path of the PEM client certificate that logs in to EJBCA (defaults to EJBCA_CLIENT_CERT)",
				},
				{
					Long:    "client-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path of the PEM key of the client certificate, not encrypted (defaults to EJBCA_CLIENT_KEY)",
				},
				{
					Long:    "ca-cert",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path of the PEM CA certificates to verify the server with, in place of the system's (defaults to EJBCA_CA_CERT)",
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
	Platforms: connection.Platforms,
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ldap/connection"
	"go.mondoo.com/mql/providers/ldap/provider"
)

var Config = plugin.Provider{
	Name: "ldap",
	// The directory is the provider's only asset, and its root (ADR 031).
	Root:    "ldap",
	ID:      "go.mondoo.com/mql/providers/ldap",
	Version: "14.0.4",
	// Every root carries `asset`, which core owns (ADR 042). The server's TLS
	// certificates are network.certificate resources.
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Platforms:       connection.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "ldap",
			Use:   "ldap",
			Short: "an LDAP directory server",
			Long: `Use the ldap provider to query the posture of an LDAP directory server, such as
OpenLDAP, 389 Directory Server or Active Directory: its root DSE, transport and
anonymous access, and the users, groups, organizational units and password
policies under a base DN.

Without --bind-dn the provider binds anonymously and sees what an anonymous
client sees. A read-only account sees more; reading password policies and
account lock state usually needs an account that may read operational
attributes.

Examples:
  mql shell ldap --host ldap.example.com --starttls --bind-dn "cn=reader,dc=example,dc=com" --password <password>
  mql shell ldap --host ldaps://dc1.example.com --bind-dn "reader@example.com" --password <password> --ca-cert ca.pem
  mql scan ldap --host ldap.example.com --ldaps -k --base-dn "ou=people,dc=example,dc=com"

Notes:
  LDAP_HOST, LDAP_PORT, LDAP_BIND_DN, LDAP_BIND_PASSWORD and LDAP_BASE_DN supply
  the same values as the flags. Without --ldaps or --starttls the connection is
  not encrypted, and a bind sends the password in the clear.
`,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OptionHost,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Host name or address of the LDAP server, or an ldap:// or ldaps:// URL",
				},
				{
					Long:    connection.OptionPort,
					Type:    plugin.FlagType_Int,
					Default: "0",
					Desc:    "Port of the LDAP server (default 636 with --ldaps, otherwise 389)",
				},
				{
					Long:    connection.OptionBindDN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "DN (or, for Active Directory, user principal name) to bind as; anonymous when unset",
				},
				{
					Long:        "password",
					Short:       "p",
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Password of the bind DN",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:        "ask-pass",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Prompt for the password of the bind DN",
					ConfigEntry: "-",
				},
				{
					Long:    connection.OptionBaseDN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "DN that searches start from (default: the server's default naming context)",
				},
				{
					Long:    connection.OptionLDAPS,
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Connect with LDAPS (TLS from the first byte)",
				},
				{
					Long:    connection.OptionStartTLS,
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Upgrade the plain LDAP connection to TLS with StartTLS",
				},
				{
					Long:    connection.OptionCACert,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Certificate authority to trust for the server certificate, either the PEM itself or a path to it",
				},
				{
					Long:    connection.OptionInsecure,
					Short:   "k",
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Skip TLS certificate verification",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=directory-service", "provider=ldap"},
			Key:          "host",
			Title:        "Host",
			Values: map[string]*inventory.AssetUrlBranch{
				"*": nil,
			},
		},
	},
}

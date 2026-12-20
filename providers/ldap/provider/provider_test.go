// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ldap/connection"
)

// Synthetic: a valid port, no flag, an out-of-range port and a wrong type.
func TestPortFlag(t *testing.T) {
	port, err := portFlag(llx.IntPrimitive(3389))
	require.NoError(t, err)
	assert.Equal(t, 3389, port)

	port, err = portFlag(nil)
	require.NoError(t, err)
	assert.Equal(t, 0, port)

	_, err = portFlag(llx.IntPrimitive(70000))
	assert.Error(t, err)

	_, err = portFlag(llx.BoolPrimitive(true))
	assert.Error(t, err)
}

// Synthetic: CLI flags for a StartTLS connection with a bind DN, and the
// conflicting --ldaps and --starttls.
func TestParseCLI(t *testing.T) {
	t.Setenv("LDAP_BIND_PASSWORD", "")
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "ldap",
		Flags: map[string]*llx.Primitive{
			connection.OptionHost:     llx.StringPrimitive("ldap.example.com"),
			connection.OptionPort:     llx.IntPrimitive(3389),
			connection.OptionStartTLS: llx.BoolPrimitive(true),
			connection.OptionInsecure: llx.BoolPrimitive(false),
			connection.OptionBindDN:   llx.StringPrimitive("cn=reader,dc=example,dc=com"),
			"password":                llx.StringPrimitive("secret"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "ldap.example.com", conf.Options[connection.OptionHost])
	assert.Equal(t, "3389", conf.Options[connection.OptionPort])
	assert.Equal(t, "true", conf.Options[connection.OptionStartTLS])
	assert.NotContains(t, conf.Options, connection.OptionInsecure)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, "cn=reader,dc=example,dc=com", conf.Credentials[0].User)
	assert.NotContains(t, conf.Options, "password", "the password is a credential, never an option")

	_, err = s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "ldap",
		Flags: map[string]*llx.Primitive{
			connection.OptionHost:     llx.StringPrimitive("h"),
			connection.OptionLDAPS:    llx.BoolPrimitive(true),
			connection.OptionStartTLS: llx.BoolPrimitive(true),
		},
	})
	assert.Error(t, err)
}

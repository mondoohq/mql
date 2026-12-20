// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
)

// Synthetic: CLI flags with placeholder credentials.
func TestParseCLI(t *testing.T) {
	t.Setenv(connection.EnvSubdomain, "")
	t.Setenv(connection.EnvEmail, "")
	t.Setenv(connection.EnvAPIToken, "")
	t.Setenv(connection.EnvOAuthToken, "")

	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "zendesk",
		Flags: map[string]*llx.Primitive{
			"subdomain":   llx.StringPrimitive("https://Acme.zendesk.com"),
			"email":       llx.StringPrimitive("admin@example.com"),
			"token":       llx.StringPrimitive("tok"),
			"oauth-token": llx.StringPrimitive("oauth"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "acme", conf.Options[connection.OptionSubdomain])
	assert.Equal(t, "admin@example.com", conf.Options[connection.OptionEmail])
	require.Len(t, conf.Credentials, 2)
	assert.Equal(t, "", conf.Credentials[0].User)
	assert.Equal(t, "tok", string(conf.Credentials[0].Secret))
	assert.Equal(t, connection.OAuthTokenUser, conf.Credentials[1].User)
}

// Synthetic: credentials from environment variables only.
func TestParseCLIEnvironmentFallback(t *testing.T) {
	t.Setenv(connection.EnvSubdomain, "envsub")
	t.Setenv(connection.EnvEmail, "")
	t.Setenv(connection.EnvAPIToken, "")
	t.Setenv(connection.EnvOAuthToken, "envoauth")

	res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "zendesk"})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "envsub", conf.Options[connection.OptionSubdomain])
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, connection.OAuthTokenUser, conf.Credentials[0].User)
}

// Synthetic: a host outside zendesk.com given as the subdomain.
func TestParseCLIRejectsBadSubdomain(t *testing.T) {
	t.Setenv(connection.EnvSubdomain, "")
	_, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "zendesk",
		Flags:     map[string]*llx.Primitive{"subdomain": llx.StringPrimitive("evil.example.com")},
	})
	assert.Error(t, err)
}

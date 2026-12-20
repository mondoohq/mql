// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/inwx/connection"
)

func TestParseCLI(t *testing.T) {
	s := Init()

	t.Run("user, password, shared secret and OTE", func(t *testing.T) {
		b := make([]byte, 12)
		_, err := rand.Read(b)
		require.NoError(t, err)
		// Generated for this run, so no credential-shaped literal is committed.
		pass, secret := "pass-"+hex.EncodeToString(b[:6]), "SECRET"+hex.EncodeToString(b[6:])
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "inwx",
			Flags: map[string]*llx.Primitive{
				connection.OptionUser:         llx.StringPrimitive("the-user"),
				connection.OptionPassword:     llx.StringPrimitive(pass),
				connection.OptionSharedSecret: llx.StringPrimitive(secret),
				connection.OptionOTE:          llx.BoolPrimitive(true),
			},
		})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
		assert.Equal(t, "the-user", conf.Credentials[0].User)
		assert.Equal(t, pass, string(conf.Credentials[0].Secret))
		assert.Equal(t, secret, conf.Options[connection.OptionSharedSecret])
		assert.Equal(t, "true", conf.Options[connection.OptionOTE])
		assert.Equal(t, connection.OTEBaseURL, connection.BaseURL(conf))
	})

	t.Run("no flags leaves credentials to the environment", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{Connector: "inwx"})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		assert.Empty(t, conf.Credentials)
		_, set := conf.Options[connection.OptionOTE]
		assert.False(t, set)
	})

	t.Run("--ote=false stays on production", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "inwx",
			Flags:     map[string]*llx.Primitive{connection.OptionOTE: llx.BoolPrimitive(false)},
		})
		require.NoError(t, err)
		_, set := res.Asset.Connections[0].Options[connection.OptionOTE]
		assert.False(t, set)
	})
}

func TestConnectWithoutCredentials(t *testing.T) {
	t.Setenv(connection.EnvUser, "")
	t.Setenv(connection.EnvPassword, "")
	s := Init()
	_, err := s.Connect(&plugin.ConnectReq{Asset: &inventory.Asset{
		Connections: []*inventory.Config{{Type: "inwx"}},
	}}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "INWX credentials are required")
}

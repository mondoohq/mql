// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/godaddy/connection"
)

func TestParseCLI(t *testing.T) {
	s := Init()

	t.Run("key, secret, shopper id and OTE", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "godaddy",
			Flags: map[string]*llx.Primitive{
				connection.OptionAPIKey:    llx.StringPrimitive("the-key"),
				connection.OptionAPISecret: llx.StringPrimitive("the-secret"),
				connection.OptionShopperID: llx.StringPrimitive("123456"),
				connection.OptionOTE:       llx.BoolPrimitive(true),
			},
		})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
		assert.Equal(t, "the-key", conf.Credentials[0].User)
		assert.Equal(t, "the-secret", string(conf.Credentials[0].Secret))
		assert.Equal(t, "123456", conf.Options[connection.OptionShopperID])
		assert.Equal(t, "true", conf.Options[connection.OptionOTE])
		assert.Equal(t, connection.OTEBaseURL, connection.BaseURL(conf))
	})

	t.Run("--ote=false stays on production", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "godaddy",
			Flags:     map[string]*llx.Primitive{connection.OptionOTE: llx.BoolPrimitive(false)},
		})
		require.NoError(t, err)
		_, set := res.Asset.Connections[0].Options[connection.OptionOTE]
		assert.False(t, set)
	})

	t.Run("token becomes a bearer credential", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "godaddy",
			Flags:     map[string]*llx.Primitive{connection.OptionToken: llx.StringPrimitive("pat")},
		})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, vault.CredentialType_bearer, conf.Credentials[0].Type)
		assert.Equal(t, "pat", string(conf.Credentials[0].Secret))
	})
}

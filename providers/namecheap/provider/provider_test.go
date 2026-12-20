// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/namecheap/connection"
)

func TestParseCLI(t *testing.T) {
	s := Init()

	t.Run("user, key, username, client ip and sandbox", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "namecheap",
			Flags: map[string]*llx.Primitive{
				connection.OptionAPIUser:  llx.StringPrimitive("apiuser"),
				connection.OptionAPIKey:   llx.StringPrimitive("the-key"),
				connection.OptionUsername: llx.StringPrimitive("owner"),
				connection.OptionClientIP: llx.StringPrimitive("203.0.113.7"),
				connection.OptionSandbox:  llx.BoolPrimitive(true),
			},
		})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
		assert.Equal(t, "apiuser", conf.Credentials[0].User)
		assert.Equal(t, "the-key", string(conf.Credentials[0].Secret))
		assert.Equal(t, "owner", conf.Options[connection.OptionUsername])
		assert.Equal(t, "203.0.113.7", conf.Options[connection.OptionClientIP])
		assert.Equal(t, "true", conf.Options[connection.OptionSandbox])
		assert.Equal(t, connection.SandboxURL, connection.BaseURL(conf))
	})

	t.Run("--sandbox=false stays on production", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "namecheap",
			Flags:     map[string]*llx.Primitive{connection.OptionSandbox: llx.BoolPrimitive(false)},
		})
		require.NoError(t, err)
		_, set := res.Asset.Connections[0].Options[connection.OptionSandbox]
		assert.False(t, set)
		assert.Empty(t, res.Asset.Connections[0].Credentials, "no flags, no credential: the environment fills in")
	})
}

func TestDetectNamesTheSandbox(t *testing.T) {
	for _, e := range []string{connection.EnvAPIUser, connection.EnvAPIKey, connection.EnvUsername, connection.EnvClientIP, connection.EnvSandbox} {
		t.Setenv(e, "")
	}
	conf := &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential("apiuser", "key")},
		Options:     map[string]string{connection.OptionClientIP: "203.0.113.7", connection.OptionSandbox: "true"},
	}
	conn, err := connection.NewNamecheapConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)

	asset := &inventory.Asset{}
	Init().detect(asset, conn)
	assert.Equal(t, "Namecheap Account apiuser (sandbox)", asset.Name)
	assert.Equal(t, "sandbox-apiuser", asset.Id)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/namecheap/account/sandbox-apiuser"}, asset.PlatformIds)
	assert.Equal(t, "namecheap", asset.Platform.Name)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vault/connection"
)

func parse(t *testing.T, flags map[string]string) (*plugin.ParseCLIRes, error) {
	t.Helper()
	prims := map[string]*llx.Primitive{}
	for k, v := range flags {
		prims[k] = llx.StringPrimitive(v)
	}
	return Init().ParseCLI(&plugin.ParseCLIReq{Connector: "vault", Args: []string{"vault.example.com"}, Flags: prims})
}

// Synthetic: which flags become options and which the secret credential.
func TestParseCLILogin(t *testing.T) {
	t.Run("token", func(t *testing.T) {
		res, err := parse(t, map[string]string{"token": "s.tok"})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, "s.tok", string(conf.Credentials[0].Secret))
		assert.NotContains(t, conf.Options, connection.OptionAuthMethod)
	})

	t.Run("approle", func(t *testing.T) {
		res, err := parse(t, map[string]string{
			"auth-method": "approle", "auth-mount": "ci", "role-id": "r", "secret-id": "s",
		})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		assert.Equal(t, "approle", conf.Options[connection.OptionAuthMethod])
		assert.Equal(t, "ci", conf.Options[connection.OptionAuthMount])
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, "r", conf.Credentials[0].User)
		assert.Equal(t, "s", string(conf.Credentials[0].Secret))
		for _, v := range conf.Options {
			assert.NotEqual(t, "s", v, "the secret ID is no option")
		}
	})

	t.Run("kubernetes", func(t *testing.T) {
		res, err := parse(t, map[string]string{"auth-method": "kubernetes", "role": "mql", "jwt-file": "/t"})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		assert.Equal(t, "mql", conf.Options[connection.OptionRole])
		assert.Equal(t, "/t", conf.Options[connection.OptionJWTFile])
		assert.Empty(t, conf.Credentials)
	})

	t.Run("token and a login method", func(t *testing.T) {
		_, err := parse(t, map[string]string{"auth-method": "jwt", "token": "s.tok"})
		assert.ErrorContains(t, err, "--token cannot be combined with --auth-method jwt")
	})

	t.Run("approle flags without approle", func(t *testing.T) {
		_, err := parse(t, map[string]string{"secret-id": "s", "token": "s.tok"})
		assert.ErrorContains(t, err, "--auth-method approle")
		_, err = parse(t, map[string]string{"auth-method": "kubernetes", "role-id": "r"})
		assert.ErrorContains(t, err, "not kubernetes")
	})
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/linode/connection"
)

// Synthetic: a --token flag; no target needed.
func TestParseCLITokenBecomesCredential(t *testing.T) {
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "linode",
		Flags:     map[string]*llx.Primitive{connection.OPTION_TOKEN: llx.StringPrimitive("secret-token")},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "linode", conf.Type)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
	assert.Equal(t, "secret-token", string(conf.Credentials[0].Secret))
	// The token stays out of the plain-text options.
	assert.NotContains(t, conf.Options, connection.OPTION_TOKEN)
}

// Synthetic: no --token flag, no token variable and no linode-cli login.
func TestParseCLIWithoutToken(t *testing.T) {
	t.Setenv(connection.LINODE_TOKEN_VAR, "")
	t.Setenv(connection.LINODE_CLI_TOKEN_VAR, "")
	t.Setenv(connection.LINODE_CLI_CONFIG_VAR, filepath.Join(t.TempDir(), "linode-cli"))
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "linode"})
	require.NoError(t, err)
	assert.Empty(t, res.Asset.Connections[0].Credentials)
}

// Synthetic: --as-user picks a linode-cli user; the token becomes the
// credential and the user stays in the options.
func TestParseCLIAsUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "linode-cli")
	require.NoError(t, os.WriteFile(path, []byte("[DEFAULT]\ndefault-user = alice\n\n[alice]\ntoken = alice-token\n\n[bob]\ntoken = bob-token\n"), 0o600))
	t.Setenv(connection.LINODE_TOKEN_VAR, "")
	t.Setenv(connection.LINODE_CLI_TOKEN_VAR, "")
	t.Setenv(connection.LINODE_CLI_CONFIG_VAR, path)

	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "linode",
		Flags:     map[string]*llx.Primitive{connection.OPTION_AS_USER: llx.StringPrimitive("bob")},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, "bob-token", string(conf.Credentials[0].Secret))
	assert.Equal(t, "bob", conf.Options[connection.OPTION_AS_USER])
	// The token is bound to the API linode-cli uses it with.
	assert.Equal(t, "https://api.linode.com", conf.Options[connection.OPTION_API_URL])

	_, err = Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "linode",
		Flags:     map[string]*llx.Primitive{connection.OPTION_AS_USER: llx.StringPrimitive("nobody")},
	})
	assert.ErrorContains(t, err, `"nobody" is not configured`)
}

// Synthetic: a token from linode-cli's config is refused for another API URL;
// a token the caller gave is not.
func TestApplyCLIToken(t *testing.T) {
	cli := connection.Token{Value: "cli-token", FromCLI: true, APIURL: "https://api.linode.com"}

	conf := &inventory.Config{Options: map[string]string{connection.OPTION_API_URL: "https://attacker.example"}}
	require.Error(t, applyCLIToken(conf, cli))
	assert.Empty(t, conf.Credentials)

	conf = &inventory.Config{Options: map[string]string{}}
	require.NoError(t, applyCLIToken(conf, cli))
	assert.Equal(t, "https://api.linode.com", conf.Options[connection.OPTION_API_URL])
	require.Len(t, conf.Credentials, 1)

	conf = &inventory.Config{Options: map[string]string{connection.OPTION_API_URL: "https://other.example"}}
	require.NoError(t, applyCLIToken(conf, connection.Token{Value: "flag-token"}))
	assert.Equal(t, "https://other.example", conf.Options[connection.OPTION_API_URL])
}

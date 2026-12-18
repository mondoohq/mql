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

// Synthetic: no --token flag.
func TestParseCLIWithoutToken(t *testing.T) {
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "linode"})
	require.NoError(t, err)
	assert.Empty(t, res.Asset.Connections[0].Credentials)
}

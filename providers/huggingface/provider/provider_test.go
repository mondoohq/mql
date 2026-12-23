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
	"go.mondoo.com/mql/providers/huggingface/connection"
)

// Synthetic: the flags `mql shell huggingface --token ...` sends.
func TestParseCLITokenIsACredential(t *testing.T) {
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "huggingface",
		Flags:     map[string]*llx.Primitive{"token": llx.StringPrimitive("hf_secret")},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]

	_, inOptions := conf.Options[connection.TokenOption]
	assert.False(t, inOptions, "the token must not be stored as an option")
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
	assert.Equal(t, "hf_secret", string(conf.Credentials[0].Secret))
}

func TestParseCLIWithoutToken(t *testing.T) {
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "huggingface"})
	require.NoError(t, err)
	assert.Empty(t, res.Asset.Connections[0].Credentials)
}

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
	"go.mondoo.com/mql/providers/datadog/connection"
)

func TestParseCLI_AccessTokenIsACredential(t *testing.T) {
	// Synthetic: a placeholder token, generated per run.
	token := "ddsat_" + t.Name()
	t.Setenv("DD_API_KEY", "")

	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "datadog",
		Flags: map[string]*llx.Primitive{
			"access-token": llx.StringPrimitive(token),
			"site":         llx.StringPrimitive("datadoghq.eu"),
		},
	})
	require.NoError(t, err)
	require.Len(t, res.Asset.Connections, 1)
	conf := res.Asset.Connections[0]

	assert.Equal(t, map[string]string{connection.OptionSite: "datadoghq.eu"}, conf.Options)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
	assert.Equal(t, connection.CredentialAccessToken, conf.Credentials[0].User)
	assert.Equal(t, token, string(conf.Credentials[0].Secret))
}

func TestParseCLI_KeyPairUnchanged(t *testing.T) {
	// Synthetic: placeholder keys, generated per run.
	t.Setenv("DD_API_KEY", "")

	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "datadog",
		Flags: map[string]*llx.Primitive{
			"api-key": llx.StringPrimitive("api-" + t.Name()),
			"app-key": llx.StringPrimitive("app-" + t.Name()),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]

	assert.Equal(t, map[string]string{connection.OptionAppKey: "app-" + t.Name()}, conf.Options)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, "", conf.Credentials[0].User)
	assert.Equal(t, "api-"+t.Name(), string(conf.Credentials[0].Secret))
}

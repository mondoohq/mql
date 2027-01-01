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
	"go.mondoo.com/mql/providers/elasticsearch/connection"
)

// Synthetic: placeholder key and password.
func TestParseCLI_APIKeyIsACredential(t *testing.T) {
	key := "test-api-key"
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "elasticsearch",
		Args:      []string{"es.example.com"},
		Flags: map[string]*llx.Primitive{
			"api-key": llx.StringPrimitive(key),
			"port":    llx.IntPrimitive(443),
		},
	})
	require.NoError(t, err)
	require.Len(t, res.Asset.Connections, 1)
	conf := res.Asset.Connections[0]

	assert.Equal(t, "es.example.com", conf.Host)
	assert.Equal(t, map[string]string{"port": "443"}, conf.Options, "the key is not an option")
	assert.NotContains(t, conf.Options, connection.OptionAPIKey)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, vault.CredentialType_bearer, conf.Credentials[0].Type)
	assert.Equal(t, key, string(conf.Credentials[0].Secret))
}

// Synthetic: placeholder key and password.
func TestParseCLI_BasicAuthBesideAPIKey(t *testing.T) {
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "elasticsearch",
		Flags: map[string]*llx.Primitive{
			"host":     llx.StringPrimitive("es.example.com"),
			"user":     llx.StringPrimitive("auditor"),
			"password": llx.StringPrimitive("pw"),
			"api-key":  llx.StringPrimitive("test-api-key"),
		},
	})
	require.NoError(t, err)
	creds := res.Asset.Connections[0].Credentials
	require.Len(t, creds, 2)
	types := []vault.CredentialType{creds[0].Type, creds[1].Type}
	assert.ElementsMatch(t, []vault.CredentialType{vault.CredentialType_bearer, vault.CredentialType_password}, types)
	for _, c := range creds {
		if c.Type == vault.CredentialType_password {
			assert.Equal(t, "auditor", c.User)
			assert.Equal(t, "pw", string(c.Secret))
		}
	}
}

// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
)

func TestParseFlagsKeepsSecretsOutOfOptions(t *testing.T) {
	conf := ParseFlags("ovh", map[string]*llx.Primitive{
		"endpoint":           llx.StringPrimitive("ovh-ca"),
		"application-key":    llx.StringPrimitive("ak"),
		"application-secret": llx.StringPrimitive("as"),
		"consumer-key":       llx.StringPrimitive("ck"),
	})
	assert.Equal(t, "ovhcloud", conf.Type, "the ovh alias maps to the ovhcloud connection")
	assert.Equal(t, map[string]string{"endpoint": "ovh-ca", "application-key": "ak"}, conf.Options)
	for _, v := range conf.Options {
		assert.NotEqual(t, "as", v)
		assert.NotEqual(t, "ck", v)
	}
	got := map[string]string{}
	for _, c := range conf.Credentials {
		assert.Equal(t, vault.CredentialType_password, c.Type)
		got[c.User] = string(c.Secret)
	}
	assert.Equal(t, map[string]string{connection.CredApplicationSecret: "as", connection.CredConsumerKey: "ck"}, got)
}

func TestParseFlagsAccessToken(t *testing.T) {
	conf := ParseFlags("ovhcloud", map[string]*llx.Primitive{
		"access-token": llx.StringPrimitive("token"),
		"endpoint":     llx.StringPrimitive("ovh-us"),
	})
	assert.Equal(t, map[string]string{"endpoint": "ovh-us"}, conf.Options)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, connection.CredAccessToken, conf.Credentials[0].User)
	assert.Equal(t, "token", string(conf.Credentials[0].Secret))
}

func TestParseFlagsOAuth2(t *testing.T) {
	conf := ParseFlags("ovhcloud", map[string]*llx.Primitive{
		"client-id":     llx.StringPrimitive("id"),
		"client-secret": llx.StringPrimitive("secret"),
	})
	assert.Equal(t, map[string]string{"client-id": "id"}, conf.Options)
	assert.Len(t, conf.Credentials, 1)
	assert.Equal(t, connection.CredClientSecret, conf.Credentials[0].User)
}

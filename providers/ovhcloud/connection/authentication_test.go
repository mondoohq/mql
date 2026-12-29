// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearOVHEnv(t *testing.T) {
	for _, k := range []string{EnvEndpoint, EnvApplicationKey, EnvApplicationSecret, EnvConsumerKey, EnvClientID, EnvClientSecret, EnvAccessToken} {
		t.Setenv(k, "")
	}
}

func TestCredentialsValidate(t *testing.T) {
	// Synthetic: flag combinations; no target showed this.
	appKey := Credentials{ApplicationKey: "ak", ApplicationSecret: "as", ConsumerKey: "ck"}
	assert.NoError(t, appKey.Validate())
	assert.Equal(t, AuthApplicationKey, appKey.Method())

	oauth := Credentials{ClientID: "id", ClientSecret: "secret"}
	assert.NoError(t, oauth.Validate())
	assert.Equal(t, AuthOAuth2, oauth.Method())

	assert.Equal(t, AuthNone, Credentials{}.Method())
	assert.NoError(t, Credentials{}.Validate())

	err := Credentials{ApplicationKey: "ak", ApplicationSecret: "as"}.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--consumer-key")

	assert.Error(t, Credentials{ClientID: "id"}.Validate())
	assert.Error(t, Credentials{ApplicationKey: "ak", ApplicationSecret: "as", ConsumerKey: "ck", ClientID: "id", ClientSecret: "s"}.Validate())

	token := Credentials{AccessToken: "token"}
	assert.NoError(t, token.Validate())
	assert.Equal(t, AuthAccessToken, token.Method())
	// An access token next to another method is refused, so it never
	// silently wins over keys someone meant to use.
	assert.Error(t, Credentials{AccessToken: "token", ClientID: "id", ClientSecret: "s"}.Validate())
	assert.Error(t, Credentials{AccessToken: "token", ApplicationKey: "ak", ApplicationSecret: "as", ConsumerKey: "ck"}.Validate())
}

func TestCredentialsFromConfigAccessToken(t *testing.T) {
	// Synthetic: the shape a hosted scan sends; no target showed this.
	clearOVHEnv(t)
	conf := &inventory.Config{
		Options:     map[string]string{OptionEndpoint: "ovh-ca"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential(CredAccessToken, "token")},
	}
	assert.Equal(t, Credentials{Endpoint: "ovh-ca", AccessToken: "token"}, CredentialsFromConfig(conf))

	t.Setenv(EnvAccessToken, "env-token")
	assert.Equal(t, "token", CredentialsFromConfig(conf).AccessToken, "the credential wins over the environment")
	assert.Equal(t, "env-token", CredentialsFromConfig(&inventory.Config{Options: map[string]string{}}).AccessToken)
}

func TestEndpointURL(t *testing.T) {
	// Measured against the go-ovh v1.10.0 endpoint table, not a live account.
	u, err := EndpointURL("ovh-ca")
	require.NoError(t, err)
	assert.Equal(t, "https://api.ca.ovhcloud.com/1.0", u)

	u, err = EndpointURL("")
	require.NoError(t, err)
	assert.Equal(t, "https://api.eu.ovhcloud.com/1.0", u)

	u, err = EndpointURL("http://127.0.0.1:8080/1.0/")
	require.NoError(t, err)
	assert.Equal(t, "http://127.0.0.1:8080/1.0", u)

	_, err = EndpointURL("ovh-mars")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ovh-eu")
}

func TestCredentialsFromConfig(t *testing.T) {
	clearOVHEnv(t)
	conf := &inventory.Config{
		Options: map[string]string{OptionEndpoint: "ovh-us", OptionApplicationKey: "ak"},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential(CredApplicationSecret, "as"),
			vault.NewPasswordCredential(CredConsumerKey, "ck"),
		},
	}
	c := CredentialsFromConfig(conf)
	assert.Equal(t, Credentials{Endpoint: "ovh-us", ApplicationKey: "ak", ApplicationSecret: "as", ConsumerKey: "ck"}, c)
}

func TestCredentialsFromEnvironment(t *testing.T) {
	clearOVHEnv(t)
	t.Setenv(EnvClientID, "env-id")
	t.Setenv(EnvClientSecret, "env-secret")
	t.Setenv(EnvEndpoint, "ovh-ca")

	c := CredentialsFromConfig(&inventory.Config{Options: map[string]string{}})
	assert.Equal(t, "env-id", c.ClientID)
	assert.Equal(t, "env-secret", c.ClientSecret)
	assert.Equal(t, "ovh-ca", c.Endpoint)

	// A flag wins over the environment.
	c = CredentialsFromConfig(&inventory.Config{
		Options:     map[string]string{OptionClientID: "flag-id"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential(CredClientSecret, "flag-secret")},
	})
	assert.Equal(t, "flag-id", c.ClientID)
	assert.Equal(t, "flag-secret", c.ClientSecret)
}

func TestCredentialsDefaultEndpoint(t *testing.T) {
	clearOVHEnv(t)
	c := CredentialsFromConfig(&inventory.Config{Options: map[string]string{}})
	assert.Equal(t, DefaultEndpoint, c.Endpoint)
}

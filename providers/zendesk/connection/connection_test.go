// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: the forms a subdomain is typed in, and invalid ones.
func TestNormalizeSubdomain(t *testing.T) {
	for in, want := range map[string]string{
		"acme":                                "acme",
		"ACME":                                "acme",
		"acme.zendesk.com":                    "acme",
		"https://acme.zendesk.com/agent/home": "acme",
		"  acme-support ":                     "acme-support",
	} {
		got, err := NormalizeSubdomain(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "evil.com/x", "a_b", "-acme", "acme.example.com"} {
		_, err := NormalizeSubdomain(in)
		assert.Error(t, err, in)
	}
}

// Synthetic: the `{email}/token:{api_token}` format from
// https://developer.zendesk.com/api-reference/introduction/security-and-auth/
func TestBasicAuthHeader(t *testing.T) {
	h := BasicAuthHeader("jdoe@example.com", "example-api-token")
	raw, err := base64.StdEncoding.DecodeString(h[len("Basic "):])
	require.NoError(t, err)
	assert.Equal(t, "jdoe@example.com/token:example-api-token", string(raw))
}

// Synthetic: each credential combination, with placeholder tokens.
func TestAuthorization(t *testing.T) {
	t.Setenv(EnvEmail, "")
	t.Setenv(EnvAPIToken, "")
	t.Setenv(EnvOAuthToken, "")

	t.Run("email and api token", func(t *testing.T) {
		conf := &inventory.Config{
			Options:     map[string]string{OptionEmail: "a@example.com"},
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "tok")},
		}
		got, err := authorization(conf)
		require.NoError(t, err)
		assert.Equal(t, BasicAuthHeader("a@example.com", "tok"), got)
	})

	t.Run("oauth token wins", func(t *testing.T) {
		conf := &inventory.Config{
			Options: map[string]string{OptionEmail: "a@example.com"},
			Credentials: []*vault.Credential{
				vault.NewPasswordCredential("", "tok"),
				vault.NewPasswordCredential(OAuthTokenUser, "oauth"),
			},
		}
		got, err := authorization(conf)
		require.NoError(t, err)
		assert.Equal(t, "Bearer oauth", got)
	})

	t.Run("api token without email", func(t *testing.T) {
		conf := &inventory.Config{
			Options:     map[string]string{},
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "tok")},
		}
		_, err := authorization(conf)
		assert.ErrorContains(t, err, "email")
	})

	t.Run("nothing configured", func(t *testing.T) {
		_, err := authorization(&inventory.Config{Options: map[string]string{}})
		assert.ErrorContains(t, err, "credentials are required")
	})

	t.Run("environment fallback", func(t *testing.T) {
		t.Setenv(EnvEmail, "env@example.com")
		t.Setenv(EnvAPIToken, "envtok")
		got, err := authorization(&inventory.Config{Options: map[string]string{}})
		require.NoError(t, err)
		assert.Equal(t, BasicAuthHeader("env@example.com", "envtok"), got)
	})
}

// Synthetic: a subdomain given as a full URL.
func TestNewZendeskConnectionBaseURL(t *testing.T) {
	t.Setenv(EnvOAuthToken, "oauth")
	conn, err := NewZendeskConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OptionSubdomain: "https://acme.zendesk.com"},
	})
	require.NoError(t, err)
	assert.Equal(t, "acme", conn.Subdomain())
	assert.Equal(t, "https://acme.zendesk.com", conn.baseURL)
}

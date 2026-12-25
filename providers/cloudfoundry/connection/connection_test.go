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

func TestAPIRoot(t *testing.T) {
	cases := []struct {
		in, root, host string
	}{
		// Measured: the forms accepted against a local Korifi 0.18.0, 2026-12-24.
		{"https://localhost", "https://localhost", "localhost"},
		{"localhost/v3/", "https://localhost", "localhost"},
		// Synthetic: other ways to write an address; no target showed these.
		{"api.sys.example.com", "https://api.sys.example.com", "api.sys.example.com"},
		{" https://api.sys.example.com:8443/ ", "https://api.sys.example.com:8443", "api.sys.example.com:8443"},
		{"https://example.com/cf/v3", "https://example.com/cf", "example.com"},
	}
	for _, c := range cases {
		root, host, err := APIRoot(c.in)
		require.NoError(t, err, c.in)
		assert.Equal(t, c.root, root, c.in)
		assert.Equal(t, c.host, host, c.in)
	}

	// Measured: an http address is refused before anything connects.
	_, _, err := APIRoot("http://localhost")
	assert.ErrorContains(t, err, "must use https")
	// Synthetic: no address, and an address without a host.
	_, _, err = APIRoot("  ")
	assert.Error(t, err)
	_, _, err = APIRoot("https://")
	assert.Error(t, err)
}

func TestNormalizeToken(t *testing.T) {
	// Measured: a token with the prefix that `cf oauth-token` prints was
	// accepted by Korifi after the prefix was removed.
	assert.Equal(t, "abc.def", normalizeToken("bearer abc.def\n"))
	assert.Equal(t, "abc.def", normalizeToken("Bearer  abc.def"))
	// Synthetic: a token without the prefix, and one that only starts alike.
	assert.Equal(t, "abc.def", normalizeToken(" abc.def "))
	assert.Equal(t, "bearerabc", normalizeToken("bearerabc"))
}

func TestNewConnectionLogin(t *testing.T) {
	t.Setenv("CLOUDFOUNDRY_TOKEN", "")
	t.Setenv("CLOUDFOUNDRY_CLIENT_ID", "")
	t.Setenv("CLOUDFOUNDRY_CLIENT_SECRET", "")
	conf := func(creds ...*vault.Credential) *inventory.Config {
		return &inventory.Config{Options: map[string]string{OptionAPI: "https://api.example.com"}, Credentials: creds}
	}

	// Measured: without a login the connection is refused with this message.
	_, err := NewCloudfoundryConnection(1, &inventory.Asset{}, conf())
	assert.ErrorContains(t, err, "a login for Cloud Foundry is required")

	// Synthetic: each kind of login, and a client without its secret.
	conn, err := NewCloudfoundryConnection(1, &inventory.Asset{}, conf(&vault.Credential{Type: vault.CredentialType_bearer, Secret: []byte("bearer tok")}))
	require.NoError(t, err)
	assert.Equal(t, "tok", conn.staticToken)
	assert.Equal(t, "api.example.com", conn.Host())

	conn, err = NewCloudfoundryConnection(1, &inventory.Asset{}, conf(vault.NewPasswordCredential("scanner", "s3")))
	require.NoError(t, err)
	assert.Equal(t, "", conn.staticToken)
	assert.Equal(t, "scanner", conn.clientID)
	assert.Equal(t, "s3", conn.clientSecret)

	t.Setenv("CLOUDFOUNDRY_CLIENT_ID", "scanner")
	_, err = NewCloudfoundryConnection(1, &inventory.Asset{}, conf())
	assert.ErrorContains(t, err, "a login for Cloud Foundry is required")

	t.Setenv("CLOUDFOUNDRY_TOKEN", "envtok")
	conn, err = NewCloudfoundryConnection(1, &inventory.Asset{}, conf())
	require.NoError(t, err)
	assert.Equal(t, "envtok", conn.staticToken)
}

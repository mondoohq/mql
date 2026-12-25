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

func TestNormalizeRegion(t *testing.T) {
	// Synthetic: connection options and environment; no target is involved.
	for in, want := range map[string]string{"": "us", "us": "us", "EU": "eu", " eu ": "eu"} {
		got, err := NormalizeRegion(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	_, err := NormalizeRegion("mars")
	assert.ErrorContains(t, err, `unknown DigiCert region "mars"`)
}

func TestNewConnectionPicksTheInstance(t *testing.T) {
	// Synthetic: connection options and environment; no target is involved.
	t.Setenv("DIGICERT_API_KEY", "")
	t.Setenv("DIGICERT_REGION", "")
	conf := &inventory.Config{
		Options:     map[string]string{OptionRegion: "eu"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "from-inventory")},
	}
	conn, err := NewDigicertConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "eu", conn.Region())
	assert.Equal(t, "https://certcentral.digicert.eu/services/v2", conn.baseURL)
	assert.Equal(t, "from-inventory", conn.apiKey)
}

func TestNewConnectionFallsBackToTheEnvironment(t *testing.T) {
	// Synthetic: connection options and environment; no target is involved.
	t.Setenv("DIGICERT_API_KEY", "from-env")
	t.Setenv("DIGICERT_REGION", "eu")
	conn, err := NewDigicertConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
	assert.Equal(t, "eu", conn.Region())
	assert.Equal(t, "from-env", conn.apiKey)

	// The inventory's instance wins over the environment's.
	conn, err = NewDigicertConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionRegion: "us"}})
	require.NoError(t, err)
	assert.Equal(t, "https://www.digicert.com/services/v2", conn.baseURL)
}

func TestNewConnectionNeedsAKey(t *testing.T) {
	// Synthetic: connection options and environment; no target is involved.
	t.Setenv("DIGICERT_API_KEY", "")
	_, err := NewDigicertConnection(1, &inventory.Asset{}, &inventory.Config{})
	assert.ErrorContains(t, err, "API key is required")
}

func TestAccountIdentifierNamesTheInstance(t *testing.T) {
	// Synthetic: connection options and environment; no target is involved.
	// Account IDs are assigned per instance, so the same number on two
	// instances must not be one asset.
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/digicert/eu/account/42", NewAccountIdentifier("eu", 42))
	assert.NotEqual(t, NewAccountIdentifier("us", 42), NewAccountIdentifier("eu", 42))
	pf := NewAccountPlatform("eu", 42)
	assert.Equal(t, "digicert-account", pf.Name)
	assert.Equal(t, []string{"digicert"}, pf.Family)
}

func TestNewConnectionAPIURLOption(t *testing.T) {
	// Synthetic: connection options and environment; no target is involved.
	t.Setenv("DIGICERT_API_KEY", "k")
	t.Setenv("DIGICERT_REGION", "")
	conn, err := NewDigicertConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OptionAPIURL: " https://proxy.example/services/v2/ "},
	})
	require.NoError(t, err)
	assert.Equal(t, "https://proxy.example/services/v2", conn.baseURL)

	_, err = NewDigicertConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OptionAPIURL: "proxy.example"},
	})
	assert.ErrorContains(t, err, "must be an http or https URL")
}

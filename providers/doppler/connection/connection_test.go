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

func TestNewConnectionToken(t *testing.T) {
	t.Setenv(TokenEnvVar, "")
	_, err := NewDopplerConnection(1, &inventory.Asset{}, &inventory.Config{})
	assert.Error(t, err)

	t.Setenv(TokenEnvVar, "env-token")
	conn, err := NewDopplerConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
	assert.Equal(t, "env-token", conn.token)
	assert.Equal(t, DefaultAPIURL, conn.baseURL)

	conf := &inventory.Config{
		Options:     map[string]string{OptionAPIURL: "http://127.0.0.1:1"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "flag-token")},
	}
	conn, err = NewDopplerConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "flag-token", conn.token, "a credential wins over the environment")
	assert.Equal(t, "http://127.0.0.1:1", conn.baseURL)
}

// Synthetic: workload identity options and their combinations.
func TestNewConnectionIdentity(t *testing.T) {
	t.Setenv(TokenEnvVar, "env-token")

	conn, err := NewDopplerConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{
		OptionIdentity: "id", OptionIdentityTokenFile: "/path/token",
	}})
	require.NoError(t, err)
	require.NotNil(t, conn.wif)
	assert.Equal(t, "id", conn.wif.identity)
	assert.Equal(t, "/path/token", conn.wif.tokenFile)
	assert.Empty(t, conn.token, "DOPPLER_TOKEN is not used with an identity")

	_, err = NewDopplerConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{OptionIdentity: "id", OptionIdentityTokenFile: "/path/token"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "flag-token")},
	})
	assert.ErrorContains(t, err, "not both")

	_, err = NewDopplerConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionIdentity: "id"}})
	assert.ErrorContains(t, err, "--identity-token-file")

	_, err = NewDopplerConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionIdentityTokenFile: "/path/token"}})
	assert.ErrorContains(t, err, "requires --identity")
}

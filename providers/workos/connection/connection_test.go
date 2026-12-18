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

// Synthetic: the fingerprint is stable, short, and does not contain the key.
func TestKeyFingerprint(t *testing.T) {
	key := "example-key"
	fp := KeyFingerprint(key)
	assert.Len(t, fp, 16)
	assert.Equal(t, fp, KeyFingerprint(key))
	assert.NotEqual(t, fp, KeyFingerprint(key+"x"))
	assert.NotContains(t, fp, key)
}

// Synthetic: the credential wins over the environment variable, which is the
// fallback; without either the connection fails.
func TestNewWorkosConnectionAPIKey(t *testing.T) {
	t.Setenv(APIKeyEnv, "key-from-env")

	conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("", "key-from-flag")}}
	conn, err := NewWorkosConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, KeyFingerprint("key-from-flag"), conn.KeyID())
	assert.Equal(t, DefaultAPIURL, conn.Client().baseURL)

	conn, err = NewWorkosConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
	assert.Equal(t, KeyFingerprint("key-from-env"), conn.KeyID())

	t.Setenv(APIKeyEnv, "")
	_, err = NewWorkosConnection(1, &inventory.Asset{}, &inventory.Config{})
	assert.ErrorContains(t, err, "API key is required")
}

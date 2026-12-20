// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers-sdk/v1/vault/inmemory"
	"go.mondoo.com/mql/types"
)

func memVault(t *testing.T, secrets map[string]string) vault.Vault {
	t.Helper()
	v := inmemory.New()
	for k, val := range secrets {
		_, err := v.Set(context.Background(), &vault.Secret{Key: k, Data: []byte(val)})
		require.NoError(t, err)
	}
	return v
}

func TestResolveVaultRefs(t *testing.T) {
	v := memVault(t, map[string]string{"gh": "ghp_secret", "a": "one", "b": "two"})
	flags := map[string]*llx.Primitive{
		"token":    llx.StringPrimitive("vault://gh"),
		"org":      llx.StringPrimitive("acme"),
		"embedded": llx.StringPrimitive("prefix vault://gh"),
		"keys":     llx.ArrayPrimitiveT([]string{"vault://a", "plain", "vault://b"}, llx.StringPrimitive, types.String),
		"verbose":  llx.BoolPrimitive(true),
	}
	require.NoError(t, resolveVaultRefs(context.Background(), flags, func() (vault.Vault, error) { return v, nil }))

	assert.Equal(t, "ghp_secret", string(flags["token"].Value))
	assert.Equal(t, "acme", string(flags["org"].Value))
	assert.Equal(t, "prefix vault://gh", string(flags["embedded"].Value), "only whole values are references")
	got := []string{}
	for _, p := range flags["keys"].Array {
		got = append(got, string(p.Value))
	}
	assert.Equal(t, []string{"one", "plain", "two"}, got)
	assert.Equal(t, llx.BoolPrimitive(true), flags["verbose"])
}

func TestResolveVaultRefsOpensNoVaultWithoutReferences(t *testing.T) {
	flags := map[string]*llx.Primitive{"org": llx.StringPrimitive("acme")}
	err := resolveVaultRefs(context.Background(), flags, func() (vault.Vault, error) {
		return nil, errors.New("must not be called")
	})
	require.NoError(t, err)
}

func TestResolveVaultRefsNamesFlagAndSecretButNotValues(t *testing.T) {
	v := memVault(t, map[string]string{"other": "hunter2"})
	flags := map[string]*llx.Primitive{"token": llx.StringPrimitive("vault://missing")}
	err := resolveVaultRefs(context.Background(), flags, func() (vault.Vault, error) { return v, nil })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing")
	assert.Contains(t, err.Error(), "--token")
	assert.NotContains(t, err.Error(), "hunter2")
}

// emptyVault answers every Get with neither a secret nor an error, as a
// vault backend may for an ID it does not hold.
type emptyVault struct{ vault.Vault }

func (emptyVault) Get(context.Context, *vault.SecretID) (*vault.Secret, error) { return nil, nil }

func TestResolveVaultRefsWhenTheVaultReturnsNoSecretAndNoError(t *testing.T) {
	open := func() (vault.Vault, error) { return emptyVault{}, nil }

	flags := map[string]*llx.Primitive{"token": llx.StringPrimitive("vault://missing")}
	err := resolveVaultRefs(context.Background(), flags, open)
	require.EqualError(t, err, `vault secret "missing" for --token not found`)

	// The same inside a list.
	flags = map[string]*llx.Primitive{"keys": llx.ArrayPrimitiveT([]string{"plain", "vault://missing"}, llx.StringPrimitive, types.String)}
	err = resolveVaultRefs(context.Background(), flags, open)
	require.EqualError(t, err, `vault secret "missing" for --keys not found`)
}

func TestOpenVaultConfig(t *testing.T) {
	_, err := openVaultConfig("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "MONDOO_VAULT_CONFIG")

	dir := t.TempDir()
	noVault := filepath.Join(dir, "inv.yml")
	require.NoError(t, os.WriteFile(noVault, []byte("spec: {}\n"), 0o600))
	_, err = openVaultConfig(noVault)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "spec.vault")

	withVault := filepath.Join(dir, "vault.yml")
	require.NoError(t, os.WriteFile(withVault, []byte("spec:\n  vault:\n    name: test\n    type: memory\n"), 0o600))
	v, err := openVaultConfig(withVault)
	require.NoError(t, err)
	assert.NotNil(t, v)
}

func TestVaultConfigIsABuiltinConnectorFlag(t *testing.T) {
	var found bool
	for _, f := range genBuiltinFlags() {
		if f.Long == VaultConfigKey {
			found = true
		}
	}
	assert.True(t, found, "every connector command takes --"+VaultConfigKey)

	_, skipped := skipFlags[VaultConfigKey]
	assert.True(t, skipped, "--"+VaultConfigKey+" must never be passed to a provider")
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/types"
)

// VaultRefPrefix marks a flag value that names a vault secret instead of
// holding it (ADR-202612190816): `--token vault://github-acme`.
const VaultRefPrefix = "vault://"

// VaultConfigKey is the flag on every connector command that names the
// inventory file whose `spec.vault` resolves the references.
const VaultConfigKey = "vault-config"

// vaultConfigEnv names that file when the flag is not set.
const vaultConfigEnv = "MONDOO_VAULT_CONFIG"

// hasVaultRefs reports whether any flag value is a vault reference, so a vault
// is only opened when it is needed.
func hasVaultRefs(flags map[string]*llx.Primitive) bool {
	for _, p := range flags {
		if len(vaultRefs(p)) > 0 {
			return true
		}
	}
	return false
}

func vaultRefs(p *llx.Primitive) []string {
	if p == nil {
		return nil
	}
	if p.Type == string(types.String) {
		if id, ok := vaultRefID(string(p.Value)); ok {
			return []string{id}
		}
		return nil
	}
	var ids []string
	for _, el := range p.Array {
		ids = append(ids, vaultRefs(el)...)
	}
	return ids
}

func vaultRefID(value string) (string, bool) {
	if !strings.HasPrefix(value, VaultRefPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(value, VaultRefPrefix)
	return id, id != ""
}

// openVaultConfig opens the vault named by an inventory file's spec.vault.
func openVaultConfig(path string) (vault.Vault, error) {
	if path == "" {
		return nil, errors.New("flags reference vault secrets (" + VaultRefPrefix + "…) but no vault is configured; set --" + VaultConfigKey + " or " + vaultConfigEnv + " to an inventory file with spec.vault")
	}
	inv, err := inventory.InventoryFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not load the vault configuration from %s: %w", path, err)
	}
	if inv.Spec == nil || inv.Spec.Vault == nil {
		return nil, fmt.Errorf("%s has no spec.vault", path)
	}
	return inv.GetVault()
}

// resolveVaultRefs replaces every `vault://<secret-id>` flag value (whole
// values only; string lists element by element) with the secret's value.
// Errors name the flag and the secret ID, never a value.
func resolveVaultRefs(ctx context.Context, flags map[string]*llx.Primitive, open func() (vault.Vault, error)) error {
	if !hasVaultRefs(flags) {
		return nil
	}
	v, err := open()
	if err != nil {
		return err
	}
	names := make([]string, 0, len(flags))
	for name := range flags {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		resolved, err := resolvePrimitive(ctx, v, name, flags[name])
		if err != nil {
			return err
		}
		flags[name] = resolved
	}
	return nil
}

func resolvePrimitive(ctx context.Context, v vault.Vault, flag string, p *llx.Primitive) (*llx.Primitive, error) {
	if p == nil {
		return nil, nil
	}
	if p.Type == string(types.String) {
		id, ok := vaultRefID(string(p.Value))
		if !ok {
			return p, nil
		}
		secret, err := v.Get(ctx, &vault.SecretID{Key: id})
		if err != nil {
			return nil, fmt.Errorf("could not read vault secret %q for --%s: %w", id, flag, err)
		}
		if secret == nil {
			return nil, fmt.Errorf("vault secret %q for --%s not found", id, flag)
		}
		return llx.StringPrimitive(string(secret.Data)), nil
	}
	if len(p.Array) == 0 {
		return p, nil
	}
	out := make([]*llx.Primitive, len(p.Array))
	for i, el := range p.Array {
		r, err := resolvePrimitive(ctx, v, flag, el)
		if err != nil {
			return nil, err
		}
		out[i] = r
	}
	return &llx.Primitive{Type: p.Type, Array: out}, nil
}

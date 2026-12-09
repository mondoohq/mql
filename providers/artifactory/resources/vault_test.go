// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVaultConfigurationRecordDecodes(t *testing.T) {
	// Synthetic: shaped like GET /access/api/v1/vault/configs as the JFrog
	// Terraform provider models it; no target showed this.
	const payload = `[
		{
			"key": "example-vault-cert",
			"type": "HashicorpVault",
			"config": {
				"url": "https://vault.example.com:8200",
				"auth": {
					"type": "Certificate",
					"certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
					"certificateKey": "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
				},
				"mounts": [{"path": "secret", "type": "KV2"}, {"path": "signing", "type": "KV1"}]
			}
		},
		{
			"key": "example-vault-approle",
			"type": "HashicorpVault",
			"config": {
				"url": "https://vault.example.com:8200",
				"auth": {"type": "AppRole", "roleId": "example-role", "secretId": "SECRET"}
			}
		}
	]`

	var records []vaultConfigurationRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &records))
	require.Len(t, records, 2)

	cert := records[0]
	assert.Equal(t, "example-vault-cert", cert.Key)
	assert.Equal(t, "HashicorpVault", cert.Type)
	assert.Equal(t, "https://vault.example.com:8200", cert.Config.URL)
	assert.Equal(t, "Certificate", cert.Config.Auth.Type)
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", cert.Config.Auth.Certificate)
	assert.Equal(t, []vaultMountRecord{{Path: "secret", Type: "KV2"}, {Path: "signing", Type: "KV1"}}, cert.Config.Mounts)

	appRole := records[1]
	assert.Equal(t, "AppRole", appRole.Config.Auth.Type)
	assert.Empty(t, appRole.Config.Auth.Certificate)
	assert.Empty(t, appRole.Config.Mounts)

	// The decoded records must not carry the private key or the AppRole secret
	// anywhere, so re-encoding them cannot leak either.
	out, err := json.Marshal(records)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")
}

func TestVaultMounts(t *testing.T) {
	// Synthetic: mounts as the Terraform provider documents them.
	got := vaultMounts([]vaultMountRecord{{Path: "secret", Type: "KV2"}})
	assert.Equal(t, []any{map[string]any{"path": "secret", "type": "KV2"}}, got)
	assert.Empty(t, vaultMounts(nil))
}

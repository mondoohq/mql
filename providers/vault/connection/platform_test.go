// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: the identity rules of a Vault asset. The cluster id is the one
// of the Vault 2.0.0 fixture (testdata/sys-health.json).
func TestVaultPlatformIDs(t *testing.T) {
	const clusterID = "e59db444-3e19-1edc-b068-0420d6ac942d"

	t.Run("unsealed cluster has the cluster id and the address", func(t *testing.T) {
		assert.Equal(t, []string{
			"//platformid.api.mondoo.app/runtime/vault/cluster/" + clusterID,
			"//platformid.api.mondoo.app/runtime/vault/address/vault.example.com:8200",
		}, VaultPlatformIDs(clusterID, "vault.example.com:8200", ""))
	})

	t.Run("sealed cluster keeps the address id", func(t *testing.T) {
		// A sealed server reports no cluster id (testdata/sealed-sys-health.json).
		// The address id is the one it shares with its unsealed scans.
		sealed := VaultPlatformIDs("", "vault.example.com:8200", "")
		unsealed := VaultPlatformIDs(clusterID, "vault.example.com:8200", "")
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/vault/address/vault.example.com:8200"}, sealed)
		assert.Contains(t, unsealed, sealed[0])
	})

	t.Run("namespaces are separate assets", func(t *testing.T) {
		root := VaultPlatformIDs(clusterID, "vault.example.com:8200", "")
		teamA := VaultPlatformIDs(clusterID, "vault.example.com:8200", "team-a")
		teamB := VaultPlatformIDs(clusterID, "vault.example.com:8200", "team-b")
		assert.Equal(t, []string{
			"//platformid.api.mondoo.app/runtime/vault/cluster/" + clusterID + "/namespace/team-a",
			"//platformid.api.mondoo.app/runtime/vault/address/vault.example.com:8200/namespace/team-a",
		}, teamA)
		for _, id := range teamA {
			assert.NotContains(t, root, id)
			assert.NotContains(t, teamB, id)
		}
	})
}

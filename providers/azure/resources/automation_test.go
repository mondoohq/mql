// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeAutomationAccountDetail(t *testing.T) {
	t.Run("customer-managed key", func(t *testing.T) {
		// Measured: GET automationAccounts/<name>?api-version=2024-10-23, eastus,
		// 2026-12-10. The service spells the block "keyvaultProperties".
		d, err := decodeAutomationAccountDetail([]byte(`{"properties":{"state":"Ok","encryption":{
			"identity":{"userAssignedIdentity":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami"},
			"keySource":"Microsoft.Keyvault",
			"keyvaultProperties":{"keyName":"mqlv-cmk","keyVersion":"02016535fffe4de995c938b5914d15eb","keyvaultUri":"https://mqlv1210cmk4fw8y.vault.azure.net"}}}}`))
		require.NoError(t, err)
		assert.Equal(t, "Ok", d.Properties.State)
		assert.Equal(t, "Microsoft.Keyvault", d.Properties.Encryption.KeySource)
		kv := d.Properties.Encryption.KeyVaultProperties
		assert.Equal(t, "mqlv-cmk", kv.KeyName)
		assert.Equal(t, "02016535fffe4de995c938b5914d15eb", kv.KeyVersion)
		assert.Equal(t, "https://mqlv1210cmk4fw8y.vault.azure.net", kv.KeyvaultURI)
		assert.Equal(t, "https://mqlv1210cmk4fw8y.vault.azure.net/keys/mqlv-cmk/02016535fffe4de995c938b5914d15eb",
			keyVaultKeyURI(kv.KeyvaultURI, kv.KeyName, kv.KeyVersion))
	})

	t.Run("platform-managed key", func(t *testing.T) {
		// Synthetic: an account on platform-managed keys has no key vault block.
		d, err := decodeAutomationAccountDetail([]byte(`{"properties":{"state":"Ok","encryption":{"keySource":"Microsoft.Automation"}}}`))
		require.NoError(t, err)
		assert.Equal(t, "Microsoft.Automation", d.Properties.Encryption.KeySource)
		assert.Empty(t, d.Properties.Encryption.KeyVaultProperties.KeyName)
		assert.Empty(t, keyVaultKeyURI(d.Properties.Encryption.KeyVaultProperties.KeyvaultURI, "", ""))
	})

	t.Run("malformed body", func(t *testing.T) {
		// Synthetic.
		_, err := decodeAutomationAccountDetail([]byte(`{"properties":`))
		assert.Error(t, err)
	})
}

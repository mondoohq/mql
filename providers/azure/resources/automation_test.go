// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"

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

	t.Run("sku comes from the GET", func(t *testing.T) {
		// Measured: GET automationAccounts/aa-keep?api-version=2023-11-01,
		// centralus, 2026-12-12. The list call returns no properties.sku for
		// the same account.
		d, err := decodeAutomationAccountDetail([]byte(`{"properties":{"sku":{"capacity":null,"family":null,"name":"Basic"},"state":"Ok"}}`))
		require.NoError(t, err)
		require.NotNil(t, d.Properties.SKU)
		require.NotNil(t, d.Properties.SKU.Name)
		assert.Equal(t, "Basic", string(*d.Properties.SKU.Name))
		assert.Nil(t, d.Properties.SKU.Family)
		assert.Nil(t, d.Properties.SKU.Capacity)
	})

	t.Run("no sku", func(t *testing.T) {
		// Synthetic: a body without a sku block; no target showed this.
		d, err := decodeAutomationAccountDetail([]byte(`{"properties":{"state":"Ok"}}`))
		require.NoError(t, err)
		assert.Nil(t, d.Properties.SKU)
	})

	t.Run("malformed body", func(t *testing.T) {
		// Synthetic.
		_, err := decodeAutomationAccountDetail([]byte(`{"properties":`))
		assert.Error(t, err)
	})
}

// automationAccountWithDetail is an account whose GET has already been read,
// so its detail fields resolve without an API call.
func automationAccountWithDetail(t *testing.T, body string) *mqlAzureSubscriptionAutomationServiceAccount {
	t.Helper()
	runtime := azureTestRuntime()
	res, err := CreateResource(runtime, "azure.subscription.automationService.account", map[string]*llx.RawData{
		"id": llx.StringData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/aa"),
	})
	require.NoError(t, err)
	acct := res.(*mqlAzureSubscriptionAutomationServiceAccount)
	d, err := decodeAutomationAccountDetail([]byte(body))
	require.NoError(t, err)
	acct.detailOnce.Do(func() { acct.detail = d })
	return acct
}

func TestAutomationAccountSkuData(t *testing.T) {
	t.Run("the GET's sku becomes skuData", func(t *testing.T) {
		// Measured: GET automationAccounts/aa-keep?api-version=2023-11-01,
		// centralus, 2026-12-12.
		acct := automationAccountWithDetail(t, `{"properties":{"sku":{"capacity":null,"family":null,"name":"Basic"},"state":"Ok"}}`)

		sku := acct.GetSkuData()
		require.NoError(t, sku.Error)
		require.NotNil(t, sku.Data)
		assert.Equal(t, "Basic", sku.Data.GetName().Data)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, sku.Data.Family.State)
	})

	// The getter keeps the null state skuData sets before returning nil, so
	// the field reads null rather than unset.
	t.Run("no sku reads null", func(t *testing.T) {
		// Synthetic: a body without a sku block; no target showed this.
		acct := automationAccountWithDetail(t, `{"properties":{"state":"Ok"}}`)

		sku := acct.GetSkuData()
		require.NoError(t, sku.Error)
		assert.Nil(t, sku.Data)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, sku.State)
	})
}

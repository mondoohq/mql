// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/provisioning"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomerManagedKeyIdentifiers(t *testing.T) {
	decode := func(t *testing.T, body string) provisioning.CustomerManagedKey {
		t.Helper()
		var k provisioning.CustomerManagedKey
		require.NoError(t, json.Unmarshal([]byte(body), &k))
		return k
	}

	t.Run("azure key", func(t *testing.T) {
		// Synthetic: Account API encryption-keys response shape for an Azure key,
		// built from the API reference; no Azure account was available.
		k := decode(t, `{
			"customer_managed_key_id": "cmk-1",
			"use_cases": ["MANAGED_SERVICES", "STORAGE"],
			"azure_key_info": {
				"key_vault_uri": "https://kv-example.vault.azure.net/",
				"key_name": "dbx-cmk",
				"version": "0123456789abcdef0123456789abcdef",
				"tenant_id": "00000000-0000-0000-0000-000000000001",
				"disk_encryption_set_id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/diskEncryptionSets/des"
			}
		}`)
		ids := customerManagedKeyIdentifiers(k)
		assert.Equal(t, "https://kv-example.vault.azure.net/", ids.keyVaultUri)
		assert.Equal(t, "dbx-cmk", ids.keyName)
		assert.Equal(t, "0123456789abcdef0123456789abcdef", ids.keyVersion)
		assert.Equal(t, "00000000-0000-0000-0000-000000000001", ids.keyVaultTenantId)
		assert.Equal(t, "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/diskEncryptionSets/des", ids.diskEncryptionSetId)
		assert.Empty(t, ids.keyArn)
		assert.Empty(t, ids.kmsKeyId)
	})

	t.Run("aws key leaves azure fields empty", func(t *testing.T) {
		// Synthetic: AWS key shape from the API reference.
		k := decode(t, `{
			"customer_managed_key_id": "cmk-2",
			"aws_key_info": {
				"key_arn": "arn:aws:kms:us-west-2:111122223333:key/abcd",
				"key_alias": "alias/dbx",
				"key_region": "us-west-2"
			}
		}`)
		ids := customerManagedKeyIdentifiers(k)
		assert.Equal(t, "arn:aws:kms:us-west-2:111122223333:key/abcd", ids.keyArn)
		assert.Equal(t, "alias/dbx", ids.keyAlias)
		assert.Equal(t, "us-west-2", ids.keyRegion)
		assert.Empty(t, ids.keyVaultUri)
		assert.Empty(t, ids.keyName)
		assert.Empty(t, ids.diskEncryptionSetId)
	})

	t.Run("gcp key", func(t *testing.T) {
		// Synthetic: GCP key shape from the API reference.
		k := decode(t, `{"customer_managed_key_id": "cmk-3", "gcp_key_info": {"kms_key_id": "projects/p/locations/global/keyRings/r/cryptoKeys/k"}}`)
		ids := customerManagedKeyIdentifiers(k)
		assert.Equal(t, "projects/p/locations/global/keyRings/r/cryptoKeys/k", ids.kmsKeyId)
		assert.Empty(t, ids.keyVaultUri)
		assert.Empty(t, ids.keyArn)
	})
}

func TestReuseKeyForClusterVolumes(t *testing.T) {
	decode := func(t *testing.T, body string) provisioning.CustomerManagedKey {
		t.Helper()
		var k provisioning.CustomerManagedKey
		require.NoError(t, json.Unmarshal([]byte(body), &k))
		return k
	}
	awsKey := func(useCases, extra string) string {
		return `{"customer_managed_key_id": "cmk-1", "use_cases": ` + useCases + `,
			"aws_key_info": {"key_arn": "arn:aws:kms:us-west-2:111122223333:key/abcd", "key_region": "us-west-2"` + extra + `}}`
	}

	t.Run("explicit false", func(t *testing.T) {
		// Synthetic: storage key that turns EBS reuse off; no Databricks account was available.
		got := reuseKeyForClusterVolumes(decode(t, awsKey(`["STORAGE"]`, `, "reuse_key_for_cluster_volumes": false`)))
		require.NotNil(t, got)
		assert.False(t, *got)
	})

	t.Run("explicit true", func(t *testing.T) {
		// Synthetic: storage key that sets EBS reuse on.
		got := reuseKeyForClusterVolumes(decode(t, awsKey(`["MANAGED_SERVICES", "STORAGE"]`, `, "reuse_key_for_cluster_volumes": true`)))
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	t.Run("omitted defaults to true", func(t *testing.T) {
		// Synthetic: storage key without the field; the API reference documents omitted as true.
		got := reuseKeyForClusterVolumes(decode(t, awsKey(`["STORAGE"]`, ``)))
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	t.Run("managed services only is null", func(t *testing.T) {
		// Synthetic: the setting applies only to STORAGE keys.
		assert.Nil(t, reuseKeyForClusterVolumes(decode(t, awsKey(`["MANAGED_SERVICES"]`, `, "reuse_key_for_cluster_volumes": true`))))
	})

	t.Run("non-aws key is null", func(t *testing.T) {
		// Synthetic: Azure storage key has no AWS key info.
		assert.Nil(t, reuseKeyForClusterVolumes(decode(t, `{"customer_managed_key_id": "cmk-2", "use_cases": ["STORAGE"],
			"azure_key_info": {"key_vault_uri": "https://kv-example.vault.azure.net/", "key_name": "k"}}`)))
	})
}

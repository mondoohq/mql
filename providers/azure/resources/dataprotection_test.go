// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/dataprotection/armdataprotection/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The regression this guards: a vault reports one storage setting per
// datastore, and folding them into a map is what lets a check ask for the vault
// store's redundancy directly. A setting missing either half must be dropped
// rather than recorded under an empty key, which would read as a datastore
// called "" with a redundancy of "".
func TestBackupVaultStorageRedundancy(t *testing.T) {
	store := func(s armdataprotection.StorageSettingStoreTypes) *armdataprotection.StorageSettingStoreTypes {
		return &s
	}
	redundancy := func(s armdataprotection.StorageSettingTypes) *armdataprotection.StorageSettingTypes {
		return &s
	}

	t.Run("no settings is an empty map, never nil", func(t *testing.T) {
		res := backupVaultStorageRedundancy(nil)
		require.NotNil(t, res)
		assert.Empty(t, res)
	})

	t.Run("nil entries are skipped", func(t *testing.T) {
		res := backupVaultStorageRedundancy([]*armdataprotection.StorageSetting{nil, nil})
		assert.Empty(t, res)
	})

	t.Run("each datastore keys its own redundancy", func(t *testing.T) {
		res := backupVaultStorageRedundancy([]*armdataprotection.StorageSetting{
			{
				DatastoreType: store(armdataprotection.StorageSettingStoreTypesVaultStore),
				Type:          redundancy(armdataprotection.StorageSettingTypesGeoRedundant),
			},
			{
				DatastoreType: store(armdataprotection.StorageSettingStoreTypesOperationalStore),
				Type:          redundancy(armdataprotection.StorageSettingTypesLocallyRedundant),
			},
		})
		assert.Equal(t, map[string]any{
			"VaultStore":       "GeoRedundant",
			"OperationalStore": "LocallyRedundant",
		}, res)
	})

	t.Run("a setting missing either half is dropped, not keyed on empty", func(t *testing.T) {
		res := backupVaultStorageRedundancy([]*armdataprotection.StorageSetting{
			{Type: redundancy(armdataprotection.StorageSettingTypesZoneRedundant)},
			{DatastoreType: store(armdataprotection.StorageSettingStoreTypesArchiveStore)},
			{},
		})
		assert.Empty(t, res)
		assert.NotContains(t, res, "")
	})
}

func TestBackupVaultImmutabilityConfig(t *testing.T) {
	immType := func(v armdataprotection.ImmutabilityType) *armdataprotection.ImmutabilityType { return &v }
	days := func(v int32) *int32 { return &v }

	// Synthetic: a vault created before the configuration existed; no target showed this.
	t.Run("no configuration is null type and null duration", func(t *testing.T) {
		typ, d := backupVaultImmutabilityConfig(nil)
		assert.Nil(t, typ)
		assert.Nil(t, d)
	})

	// Measured: backup vault created at API 2026-07-01 in centralus, 2026-12-03; 30 days is the API minimum.
	t.Run("time-based reports its duration", func(t *testing.T) {
		typ, d := backupVaultImmutabilityConfig(&armdataprotection.ImmutabilityConfiguration{
			Type:           immType(armdataprotection.ImmutabilityTypeTimeBased),
			DurationInDays: days(30),
		})
		require.NotNil(t, typ)
		require.NotNil(t, d)
		assert.Equal(t, "TimeBased", *typ)
		assert.Equal(t, int32(30), *d)
	})

	// Measured: backup vault set to AsPerPolicy at API 2026-07-01 in centralus, 2026-12-03; the API returned no duration.
	t.Run("as-per-policy has a null duration", func(t *testing.T) {
		typ, d := backupVaultImmutabilityConfig(&armdataprotection.ImmutabilityConfiguration{
			Type: immType(armdataprotection.ImmutabilityTypeAsPerPolicy),
		})
		require.NotNil(t, typ)
		assert.Equal(t, "AsPerPolicy", *typ)
		assert.Nil(t, d)
	})

	// Synthetic: a stray duration on a policy-based vault must not read as a fixed window.
	t.Run("as-per-policy drops any duration", func(t *testing.T) {
		typ, d := backupVaultImmutabilityConfig(&armdataprotection.ImmutabilityConfiguration{
			Type:           immType(armdataprotection.ImmutabilityTypeAsPerPolicy),
			DurationInDays: days(7),
		})
		require.NotNil(t, typ)
		assert.Equal(t, "AsPerPolicy", *typ)
		assert.Nil(t, d)
	})

	// Synthetic: a duration without a type is not trusted as time-based.
	t.Run("missing type is null type and null duration", func(t *testing.T) {
		typ, d := backupVaultImmutabilityConfig(&armdataprotection.ImmutabilityConfiguration{DurationInDays: days(7)})
		assert.Nil(t, typ)
		assert.Nil(t, d)
	})
}

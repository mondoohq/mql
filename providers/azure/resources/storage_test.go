// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	storage "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/storage/armstorage/v4"
	"github.com/stretchr/testify/assert"
)

func TestStorageTurboTier(t *testing.T) {
	t.Run("absent configuration is null, not disabled", func(t *testing.T) {
		enabled, target := storageTurboTier(nil)
		assert.Nil(t, enabled)
		assert.Nil(t, target)
	})
	t.Run("enabled without target leaves target null", func(t *testing.T) {
		enabled, target := storageTurboTier(&storage.TurboTier{Status: ptr(storage.TurboTierStatusEnabled)})
		if assert.NotNil(t, enabled) {
			assert.True(t, *enabled)
		}
		assert.Nil(t, target)
	})
	t.Run("disabled reads false", func(t *testing.T) {
		enabled, _ := storageTurboTier(&storage.TurboTier{Status: ptr(storage.TurboTierStatusDisabled)})
		if assert.NotNil(t, enabled) {
			assert.False(t, *enabled)
		}
	})
	t.Run("target percent is carried", func(t *testing.T) {
		enabled, target := storageTurboTier(&storage.TurboTier{
			Status:        ptr(storage.TurboTierStatusEnabled),
			TargetPercent: new(int32(35)),
		})
		if assert.NotNil(t, enabled) {
			assert.True(t, *enabled)
		}
		if assert.NotNil(t, target) {
			assert.Equal(t, int64(35), *target)
		}
	})
	t.Run("target without status leaves enabled null", func(t *testing.T) {
		enabled, target := storageTurboTier(&storage.TurboTier{TargetPercent: new(int32(20))})
		assert.Nil(t, enabled)
		if assert.NotNil(t, target) {
			assert.Equal(t, int64(20), *target)
		}
	})
}

// Synthetic: container IDs in the documented ARM shape.
func TestStorageAccountIDOfContainer(t *testing.T) {
	acc := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acc"
	assert.Equal(t, acc, storageAccountIDOfContainer(acc+"/blobServices/default/containers/logs"))
	assert.Equal(t, acc, storageAccountIDOfContainer(acc+"/blobservices/default/containers/logs"))
	assert.Equal(t, "", storageAccountIDOfContainer(acc))
	assert.Equal(t, "", storageAccountIDOfContainer(""))
}

// Synthetic: container records with and without the details that only the
// per-container read returns.
func TestNewContainerImmutability(t *testing.T) {
	t.Run("a policy with its details", func(t *testing.T) {
		got := newContainerImmutability(&storage.ContainerProperties{
			HasImmutabilityPolicy: new(true),
			ImmutabilityPolicy: &storage.ImmutabilityPolicyProperties{Properties: &storage.ImmutabilityPolicyProperty{
				State:                                 new(storage.ImmutabilityPolicyStateLocked),
				ImmutabilityPeriodSinceCreationInDays: new(int32(30)),
				AllowProtectedAppendWrites:            new(true),
			}},
		})
		assert.Equal(t, containerImmutability{
			state: new("Locked"), periodDays: new(int32(30)), allowAppendWrites: new(true), allowAppendWritesAll: new(false),
		}, got)
	})
	t.Run("a policy whose details could not be read is null", func(t *testing.T) {
		assert.Equal(t, containerImmutability{}, newContainerImmutability(&storage.ContainerProperties{HasImmutabilityPolicy: new(true)}))
	})
	t.Run("no policy", func(t *testing.T) {
		none := containerImmutability{
			state: new(""), periodDays: new(int32(0)), allowAppendWrites: new(false), allowAppendWritesAll: new(false),
		}
		assert.Equal(t, none, newContainerImmutability(nil))
		assert.Equal(t, none, newContainerImmutability(&storage.ContainerProperties{HasImmutabilityPolicy: new(false), HasLegalHold: new(true)}))
	})
}

// Synthetic: as above, for legal holds.
func TestContainerLegalHoldTags(t *testing.T) {
	assert.Equal(t, []any{}, containerLegalHoldTags(nil).Value)
	assert.Equal(t, []any{}, containerLegalHoldTags(&storage.ContainerProperties{HasLegalHold: new(false)}).Value)
	assert.Nil(t, containerLegalHoldTags(&storage.ContainerProperties{HasLegalHold: new(true)}).Value)
	assert.Equal(t, []any{map[string]any{"tag": "case-1"}}, containerLegalHoldTags(&storage.ContainerProperties{
		HasLegalHold: new(true),
		LegalHold:    &storage.LegalHoldProperties{Tags: []*storage.TagProperty{nil, {Tag: new("case-1")}}},
	}).Value)
}

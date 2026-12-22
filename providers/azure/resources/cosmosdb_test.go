// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	cosmosdb "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/cosmos/armcosmos/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCosmosAccountBackupPolicy(t *testing.T) {
	account := func(t *testing.T, name string, policy cosmosdb.BackupPolicyClassification) *mqlAzureSubscriptionCosmosDbServiceAccount {
		t.Helper()
		res, err := cosmosAccountToMql(cacheIDTestRuntime(), &cosmosdb.DatabaseAccountGetResults{
			ID:         new("/subscriptions/s/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/" + name),
			Name:       new(name),
			Properties: &cosmosdb.DatabaseAccountGetProperties{BackupPolicy: policy},
		})
		require.NoError(t, err)
		return res.(*mqlAzureSubscriptionCosmosDbServiceAccount)
	}

	t.Run("periodic", func(t *testing.T) {
		a := account(t, "periodic", &cosmosdb.PeriodicModeBackupPolicy{
			Type: new(cosmosdb.BackupPolicyTypePeriodic),
			PeriodicModeProperties: &cosmosdb.PeriodicModeProperties{
				BackupIntervalInMinutes:        new(int32(240)),
				BackupRetentionIntervalInHours: new(int32(8)),
				BackupStorageRedundancy:        new(cosmosdb.BackupStorageRedundancyGeo),
			},
		})
		assert.Equal(t, "Periodic", a.BackupType.Data)
		assert.Equal(t, int64(240), a.BackupIntervalInMinutes.Data)
		assert.Equal(t, int64(8), a.BackupRetentionIntervalInHours.Data)
		assert.Equal(t, "Geo", a.BackupStorageRedundancy.Data)
	})
	t.Run("continuous has no periodic settings", func(t *testing.T) {
		a := account(t, "continuous", &cosmosdb.ContinuousModeBackupPolicy{Type: new(cosmosdb.BackupPolicyTypeContinuous)})
		assert.Equal(t, "Continuous", a.BackupType.Data)
		assert.True(t, a.BackupIntervalInMinutes.IsNull())
		assert.True(t, a.BackupRetentionIntervalInHours.IsNull())
		assert.True(t, a.BackupStorageRedundancy.IsNull())
	})
	t.Run("no policy in the answer", func(t *testing.T) {
		assert.True(t, account(t, "none", nil).BackupType.IsNull())
	})
}

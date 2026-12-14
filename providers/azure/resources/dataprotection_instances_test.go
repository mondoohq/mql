// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/dataprotection/armdataprotection/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackupSolutionType(t *testing.T) {
	decode := func(t *testing.T, raw string) *armdataprotection.PolicyParameters {
		var p armdataprotection.PolicyParameters
		require.NoError(t, json.Unmarshal([]byte(raw), &p))
		return &p
	}

	// Synthetic: no policy parameters at all, as for a managed disk instance.
	t.Run("no parameters is null", func(t *testing.T) {
		assert.Nil(t, backupSolutionType(nil))
	})

	// Measured: PostgreSQL 16 flexible server backup instance read at API 2026-07-01 in centralus, 2026-12-03.
	t.Run("postgres flexible server reports its backup type", func(t *testing.T) {
		got := backupSolutionType(decode(t, `{"backupDatasourceParametersList":[
			{"objectType":"PostgreSqlFlexibleServerBackupDatasourceParameters","backupSolutionType":"LogicalBackup"}]}`))
		require.NotNil(t, got)
		assert.Equal(t, "LogicalBackup", *got)
	})

	// Synthetic: a blob backup carries other datasource parameters, which must not be read as a backup type.
	t.Run("other datasource parameters are null", func(t *testing.T) {
		got := backupSolutionType(decode(t, `{"backupDatasourceParametersList":[
			{"objectType":"BlobBackupDatasourceParameters","containersList":["c1"]}]}`))
		assert.Nil(t, got)
	})

	// Synthetic: a postgres entry whose type is unset stays null rather than empty.
	t.Run("postgres entry without a type is null", func(t *testing.T) {
		got := backupSolutionType(decode(t, `{"backupDatasourceParametersList":[
			{"objectType":"PostgreSqlFlexibleServerBackupDatasourceParameters"}]}`))
		assert.Nil(t, got)
	})
}

func TestRecoveryPointArgs(t *testing.T) {
	decode := func(t *testing.T, raw string) *armdataprotection.AzureBackupRecoveryPointResource {
		var rp armdataprotection.AzureBackupRecoveryPointResource
		require.NoError(t, json.Unmarshal([]byte(raw), &rp))
		return &rp
	}
	const id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.DataProtection/backupVaults/v/backupInstances/bi/recoveryPoints/rp1"

	// Measured: managed disk recovery point in an AsPerPolicy vault, read at API 2026-07-01 in centralus, 2026-12-03.
	t.Run("operational-store disk point", func(t *testing.T) {
		args := recoveryPointArgs(decode(t, `{"id":"`+id+`","name":"d4e6d319bf0e44668e6c5fd5af166141","properties":{
			"friendlyName":"d4e6d319bf0e44668e6c5fd5af166141",
			"immutabilityProperties":{"isImmutable":true},
			"objectType":"AzureBackupDiscreteRecoveryPoint",
			"policyName":"disk-policy",
			"recoveryPointDataStoresDetails":[{"creationTime":"2026-12-03T13:19:42.4227456Z","id":"5282d576-c10b-4387-9eb6-b4510964941c","state":"COMMITTED","type":"OperationalStore","visible":true}],
			"recoveryPointId":"d4e6d319bf0e44668e6c5fd5af166141",
			"recoveryPointState":"Completed",
			"recoveryPointTime":"2026-12-03T13:20:45.2598611Z",
			"recoveryPointType":"Incremental",
			"retentionTagName":"Default",
			"retentionTagVersion":"639319005793986907"}}`))

		assert.Equal(t, "Incremental", args["recoveryPointType"].Value)
		assert.Equal(t, "Completed", args["recoveryPointState"].Value)
		assert.Equal(t, "Default", args["retentionTagName"].Value)
		assert.Equal(t, []any{"OperationalStore"}, args["dataStoreTypes"].Value)
		assert.Equal(t, true, args["isImmutable"].Value)
		assert.Nil(t, args["immutabilityExpiryTime"].Value)
		assert.Nil(t, args["expiryTime"].Value)
		assert.Equal(t, time.Date(2026, 12, 3, 13, 20, 45, 259861100, time.UTC), *args["recoveryPointTime"].Value.(*time.Time))
	})

	// Synthetic: every optional field set, including a time-based window end; no target showed this.
	t.Run("discrete point maps every field", func(t *testing.T) {
		args := recoveryPointArgs(decode(t, `{"id":"`+id+`","name":"rp1","properties":{
			"objectType":"AzureBackupDiscreteRecoveryPoint",
			"friendlyName":"daily",
			"recoveryPointTime":"2026-11-30T02:00:00Z",
			"recoveryPointType":"Full",
			"recoveryPointState":"Completed",
			"expiryTime":"2026-12-30T02:00:00Z",
			"retentionTagName":"Default",
			"recoveryPointDataStoresDetails":[{"type":"OperationalStore"},{"type":"VaultStore"}],
			"immutabilityProperties":{"isImmutable":true,"expiryTime":"2026-12-07T02:00:00Z"}}}`))

		assert.Equal(t, id, args["id"].Value)
		assert.Equal(t, "rp1", args["name"].Value)
		assert.Equal(t, "daily", args["friendlyName"].Value)
		assert.Equal(t, "Full", args["recoveryPointType"].Value)
		assert.Equal(t, "Completed", args["recoveryPointState"].Value)
		assert.Equal(t, "Default", args["retentionTagName"].Value)
		assert.Equal(t, []any{"OperationalStore", "VaultStore"}, args["dataStoreTypes"].Value)
		assert.Equal(t, true, args["isImmutable"].Value)
		assert.Equal(t, time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC), *args["recoveryPointTime"].Value.(*time.Time))
		assert.Equal(t, time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC), *args["expiryTime"].Value.(*time.Time))
		assert.Equal(t, time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC), *args["immutabilityExpiryTime"].Value.(*time.Time))
	})

	// Synthetic: a point outside its immutability window; no target showed this.
	t.Run("expired immutability reads false", func(t *testing.T) {
		args := recoveryPointArgs(decode(t, `{"id":"`+id+`","name":"rp1","properties":{
			"objectType":"AzureBackupDiscreteRecoveryPoint",
			"recoveryPointTime":"2026-11-30T02:00:00Z",
			"immutabilityProperties":{"isImmutable":false}}}`))
		assert.Equal(t, false, args["isImmutable"].Value)
	})

	// Synthetic: no immutability properties means unknown, not mutable.
	t.Run("absent immutability is null, not false", func(t *testing.T) {
		args := recoveryPointArgs(decode(t, `{"id":"`+id+`","name":"rp1","properties":{
			"objectType":"AzureBackupDiscreteRecoveryPoint",
			"recoveryPointTime":"2026-11-30T02:00:00Z"}}`))
		assert.Nil(t, args["isImmutable"].Value)
		assert.Nil(t, args["immutabilityExpiryTime"].Value)
		assert.Nil(t, args["expiryTime"].Value)
		assert.Equal(t, []any{}, args["dataStoreTypes"].Value)
	})

	// Synthetic: a recovery point kind other than discrete keeps its id and name only.
	t.Run("non-discrete point keeps id and name only", func(t *testing.T) {
		args := recoveryPointArgs(decode(t, `{"id":"`+id+`","name":"rp1","properties":{"objectType":"SomeFutureRecoveryPoint"}}`))
		assert.Equal(t, id, args["id"].Value)
		assert.Equal(t, "rp1", args["name"].Value)
		assert.Nil(t, args["recoveryPointTime"].Value)
		assert.Nil(t, args["isImmutable"].Value)
	})
}

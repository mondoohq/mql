// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	flexible "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/postgresql/armpostgresqlflexibleservers/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecureTransportRequired(t *testing.T) {
	val := func(s string) *string { return &s }

	// Synthetic: require_secure_transport is `on` or `off` in the Azure API;
	// no PostgreSQL flexible server was available to measure. A server that
	// reports no value keeps the default, which enforces TLS.
	assert.True(t, secureTransportRequired(nil), "an unreported parameter keeps the default")
	assert.True(t, secureTransportRequired(val("on")))
	assert.True(t, secureTransportRequired(val("ON")))
	assert.False(t, secureTransportRequired(val("off")))
	assert.False(t, secureTransportRequired(val("OFF")))
	assert.False(t, secureTransportRequired(val(" off ")))
}

func TestPostgresEntraAdministratorArgs(t *testing.T) {
	decode := func(t *testing.T, raw string) *flexible.AdministratorMicrosoftEntra {
		t.Helper()
		entry := &flexible.AdministratorMicrosoftEntra{}
		require.NoError(t, entry.UnmarshalJSON([]byte(raw)))
		return entry
	}

	t.Run("group administrator", func(t *testing.T) {
		// Synthetic: record in the shape the Azure REST reference documents
		// for Microsoft.DBforPostgreSQL/flexibleServers/administrators, with
		// invented identifiers; no PostgreSQL flexible server was available
		// to measure. Every value differs from the others, so a field read
		// from the wrong property fails here.
		entry := decode(t, `{
			"id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1/administrators/11111111-1111-1111-1111-111111111111",
			"name": "11111111-1111-1111-1111-111111111111",
			"type": "Microsoft.DBforPostgreSQL/flexibleServers/administrators",
			"properties": {
				"objectId": "11111111-1111-1111-1111-111111111111",
				"principalName": "pg-admins",
				"principalType": "Group",
				"tenantId": "22222222-2222-2222-2222-222222222222"
			}
		}`)
		args, err := postgresEntraAdministratorArgs(entry)
		require.NoError(t, err)
		assert.Equal(t, "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1/administrators/11111111-1111-1111-1111-111111111111", args["id"].Value)
		assert.Equal(t, "11111111-1111-1111-1111-111111111111", args["name"].Value)
		assert.Equal(t, "Microsoft.DBforPostgreSQL/flexibleServers/administrators", args["type"].Value)
		assert.Equal(t, "pg-admins", args["principalName"].Value)
		assert.Equal(t, "Group", args["principalType"].Value)
		assert.Equal(t, "11111111-1111-1111-1111-111111111111", args["objectId"].Value)
		assert.Equal(t, "22222222-2222-2222-2222-222222222222", args["tenantId"].Value)
	})

	t.Run("name and object ID are read separately", func(t *testing.T) {
		// Synthetic: Azure names the administrator resource after the object
		// ID, so the case above cannot tell the two apart. This record gives
		// them different values; no target showed this.
		entry := decode(t, `{
			"id": "/subscriptions/s/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1/administrators/a",
			"name": "resource-name",
			"properties": {"objectId": "33333333-3333-3333-3333-333333333333", "principalName": "alice@example.com", "principalType": "User"}
		}`)
		args, err := postgresEntraAdministratorArgs(entry)
		require.NoError(t, err)
		assert.Equal(t, "resource-name", args["name"].Value)
		assert.Equal(t, "33333333-3333-3333-3333-333333333333", args["objectId"].Value)
		assert.Equal(t, "alice@example.com", args["principalName"].Value)
		assert.Equal(t, "User", args["principalType"].Value)
	})

	t.Run("unreported values stay null", func(t *testing.T) {
		// Synthetic: a record without a properties object, and one whose
		// properties leave out the type and the tenant; no target showed
		// this. A null must not become an empty string, which a query such
		// as `principalType != "User"` would read as an answer.
		for _, raw := range []string{
			`{"id": "/subscriptions/s/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1/administrators/b"}`,
			`{"id": "/subscriptions/s/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1/administrators/b", "properties": {"principalName": "bob@example.com"}}`,
		} {
			args, err := postgresEntraAdministratorArgs(decode(t, raw))
			require.NoError(t, err)
			assert.Nil(t, args["principalType"].Value)
			assert.Nil(t, args["tenantId"].Value)
			assert.Nil(t, args["objectId"].Value)
		}
	})

	t.Run("a record without a resource ID is refused", func(t *testing.T) {
		// Synthetic: the resource ID is the cache key, so two records without
		// one would collide and the second would report the first one's
		// principal; no target showed this.
		for _, raw := range []string{
			`{"properties": {"objectId": "44444444-4444-4444-4444-444444444444", "principalType": "User"}}`,
			`{"id": "", "properties": {"objectId": "44444444-4444-4444-4444-444444444444", "principalType": "User"}}`,
		} {
			_, err := postgresEntraAdministratorArgs(decode(t, raw))
			assert.Error(t, err)
		}
	})
}

func TestPostgresMaintenanceEventToMql(t *testing.T) {
	// Synthetic: a rescheduled event; no target showed this.
	var e flexible.MaintenanceEventResource
	require.NoError(t, json.Unmarshal([]byte(`{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg/maintenanceEvents/e", "name": "e", "properties": {
		"status": "Rescheduled", "maintenanceType": "PlannedMaintenance", "deferrable": false,
		"startTime": "2027-01-10T02:00:00Z", "originalStartTime": "2027-01-03T02:00:00Z", "rescheduledFrom": "2027-01-03T02:00:00Z",
		"estimatedDowntime": "PT60S"}}`), &e))
	res, err := postgresMaintenanceEventToMql(azureTestRuntime(), &e)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionPostgreSqlServiceFlexibleServerMaintenanceEvent)
	assert.Equal(t, "Rescheduled", got.Status.Data)
	assert.Equal(t, 10, got.StartsAt.Data.Day())
	assert.Equal(t, 3, got.OriginallyStartsAt.Data.Day())
	assert.Equal(t, "PT60S", got.EstimatedDowntime.Data)
	assert.False(t, got.Deferrable.Data)
	assert.True(t, got.DeferralDeadline.IsNull())
}

func TestPostgresUpgradePrecheckToMql(t *testing.T) {
	// Synthetic: a failed precheck with one failed rule; no target showed this.
	var c flexible.MajorVersionUpgradePrecheckResource
	require.NoError(t, json.Unmarshal([]byte(`{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg/majorVersionUpgradePrecheck/c", "name": "c", "properties": {
		"status": "Failed", "targetVersion": "18",
		"precheckResult": {"upgradeSequence": {"sourceVersion": "14", "targetVersion": "18"}, "errorInfo": [null, {"errorMessage": "extension not supported"}]},
		"policyDetails": [{"policyName": "extensions", "passed": false, "errorCode": 7}, null, {"policyName": "replicas", "passed": true}]}}`), &c))
	res, err := postgresUpgradePrecheckToMql(azureTestRuntime(), &c)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionPostgreSqlServiceFlexibleServerMajorVersionUpgradePrecheck)
	assert.Equal(t, "14", got.SourceVersion.Data)
	assert.Equal(t, "18", got.TargetVersion.Data)
	assert.Equal(t, []any{"extension not supported"}, got.Errors.Data)
	require.Len(t, got.Policies.Data, 2)
	failed := got.Policies.Data[0].(*mqlAzureSubscriptionPostgreSqlServiceFlexibleServerMajorVersionUpgradePrecheckPolicy)
	passed := got.Policies.Data[1].(*mqlAzureSubscriptionPostgreSqlServiceFlexibleServerMajorVersionUpgradePrecheckPolicy)
	assert.False(t, failed.Passed.Data)
	assert.Equal(t, int64(7), failed.ErrorCode.Data)
	assert.True(t, passed.Passed.Data)
	assert.True(t, passed.ErrorCode.IsNull())
}

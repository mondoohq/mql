// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	sqlvm "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/sqlvirtualmachine/armsqlvirtualmachine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"testing"
)

// sqlVMWithSettings decodes a SQL virtual machine body and returns the resource
// as if its settings had been read.
func sqlVMWithSettings(t *testing.T, body string) *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine {
	t.Helper()
	var vm sqlvm.SQLVirtualMachine
	require.NoError(t, json.Unmarshal([]byte(body), &vm))
	res, err := sqlVMToMql(azureTestRuntime(), &vm)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine)
	got.expanded = orZero(vm.Properties)
	return got
}

func TestSQLVMSettings(t *testing.T) {
	// Synthetic: shaped after the 2023-10-01 REST reference; no target showed this.
	vm := sqlVMWithSettings(t, `{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.SqlVirtualMachine/sqlVirtualMachines/v", "name": "v", "properties": {
		"virtualMachineResourceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/v",
		"sqlImageOffer": "SQL2022-WS2022", "sqlImageSku": "Enterprise", "sqlServerLicenseType": "AHUB", "leastPrivilegeMode": "Enabled",
		"autoBackupSettings": {"enable": true, "enableEncryption": false, "retentionPeriod": 30, "daysOfWeek": ["Monday", "Friday"],
			"storageAccountUrl": "https://sqlbackups.blob.core.windows.net/"},
		"autoPatchingSettings": {"enable": true, "dayOfWeek": "Sunday", "maintenanceWindowStartingHour": 0, "maintenanceWindowDuration": 60},
		"assessmentSettings": {"enable": true, "schedule": {"enable": false, "monthlyOccurrence": -1}},
		"keyVaultCredentialSettings": {"enable": true, "credentialName": "cred", "azureKeyVaultUrl": "https://sqlkeys.vault.azure.net/"},
		"serverConfigurationsManagementSettings": {
			"sqlConnectivityUpdateSettings": {"connectivityType": "PUBLIC", "port": 1433},
			"sqlInstanceSettings": {"maxDop": 8, "isLpimEnabled": true}}
	}}`)
	assert.Equal(t, "AHUB", vm.LicenseType.Data)
	assert.Contains(t, vm.cacheVMID, "virtualMachines/v")

	backup, err := vm.backupConfiguration()
	require.NoError(t, err)
	assert.True(t, backup.Enabled.Data)
	assert.False(t, backup.EncryptionEnabled.Data)
	assert.False(t, backup.EncryptionEnabled.IsNull())
	assert.Equal(t, int64(30), backup.RetentionDays.Data)
	assert.Equal(t, []any{"Monday", "Friday"}, backup.DaysOfWeek.Data)
	assert.Equal(t, "sqlbackups", backup.cacheStorageAccountName)

	patching, err := vm.patchingConfiguration()
	require.NoError(t, err)
	assert.Equal(t, "Sunday", patching.DayOfWeek.Data)
	assert.Equal(t, int64(0), patching.MaintenanceWindowStartHour.Data)
	assert.False(t, patching.MaintenanceWindowStartHour.IsNull())
	assert.Equal(t, int64(60), patching.MaintenanceWindowDurationMinutes.Data)

	assessment, err := vm.assessmentConfiguration()
	require.NoError(t, err)
	assert.True(t, assessment.Enabled.Data)
	assert.False(t, assessment.ScheduleEnabled.Data)
	assert.Equal(t, int64(-1), assessment.MonthlyOccurrence.Data)

	keyVault, err := vm.keyVaultConfiguration()
	require.NoError(t, err)
	assert.Equal(t, "cred", keyVault.CredentialName.Data)
	assert.Equal(t, "sqlkeys", keyVault.cacheVaultName)

	connectivity, err := vm.connectivityConfiguration()
	require.NoError(t, err)
	assert.Equal(t, "PUBLIC", connectivity.ConnectivityType.Data)
	assert.Equal(t, int64(1433), connectivity.Port.Data)

	instance, err := vm.instanceConfiguration()
	require.NoError(t, err)
	assert.Equal(t, int64(8), instance.MaxDegreeOfParallelism.Data)
	assert.True(t, instance.LockPagesInMemoryEnabled.Data)
	assert.True(t, instance.MaxServerMemoryMb.IsNull())
}

func TestSQLVMWithoutSettings(t *testing.T) {
	// Synthetic: a machine on which nothing was configured; no target showed this.
	vm := sqlVMWithSettings(t, `{"id": "bare", "properties": {}}`)
	backup, err := vm.backupConfiguration()
	require.NoError(t, err)
	assert.Nil(t, backup)
	assert.True(t, vm.BackupConfiguration.IsNull())
	connectivity, err := vm.connectivityConfiguration()
	require.NoError(t, err)
	assert.Nil(t, connectivity)
	assert.True(t, vm.ConnectivityConfiguration.IsNull())
	group, err := vm.group()
	require.NoError(t, err)
	assert.Nil(t, group)
}

func TestSQLVMsOfGroup(t *testing.T) {
	// Synthetic: group IDs that differ only in case; no target showed this.
	in, out, alone := &mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine{}, &mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine{}, &mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine{}
	in.cacheGroupID, out.cacheGroupID = "/RG/Group-A", "/rg/group-b"
	assert.Equal(t, []any{in}, sqlVMsOfGroup([]any{out, in, alone}, "/rg/group-a"))
}

func TestSQLVMListenerEndpoints(t *testing.T) {
	// Synthetic: one load-balanced and one multi-subnet address; no target showed this.
	var p sqlvm.AvailabilityGroupListenerProperties
	require.NoError(t, json.Unmarshal([]byte(`{
		"loadBalancerConfigurations": [null, {"loadBalancerResourceId": "lb", "publicIpAddressResourceId": "pip", "probePort": 59999,
			"privateIpAddress": {"ipAddress": "10.0.0.5", "subnetResourceId": "s1"}, "sqlVirtualMachineInstances": ["a", "b"]}],
		"multiSubnetIpConfigurations": [{"privateIpAddress": {"ipAddress": "10.0.1.5", "subnetResourceId": "s2"}, "sqlVirtualMachineInstance": "c"}]
	}`), &p))
	got := sqlVMListenerEndpoints(&p)
	require.Len(t, got, 2)
	assert.Equal(t, "10.0.0.5", *got[0].privateIP)
	assert.Equal(t, int32(59999), *got[0].probePort)
	assert.Equal(t, "lb", got[0].loadBalancerID)
	assert.Equal(t, "pip", got[0].publicIPID)
	assert.Equal(t, []string{"a", "b"}, got[0].vmIDs)
	assert.Equal(t, "10.0.1.5", *got[1].privateIP)
	assert.Equal(t, "s2", *got[1].subnetID)
	assert.Nil(t, got[1].probePort)
	assert.Empty(t, got[1].loadBalancerID)
	assert.Equal(t, []string{"c"}, got[1].vmIDs)
}

func TestSQLVMGroupToMql(t *testing.T) {
	// Synthetic: a group in an Active Directory domain; no target showed this.
	var g sqlvm.Group
	require.NoError(t, json.Unmarshal([]byte(`{"id": "g", "name": "g", "properties": {"wsfcDomainProfile": {
		"domainFqdn": "corp.example.com", "sqlServiceAccount": "sqlsvc@corp.example.com", "isSqlServiceAccountGmsa": false}}}`), &g))
	res, err := sqlVMGroupToMql(azureTestRuntime(), &g)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceGroup)
	assert.Equal(t, "corp.example.com", got.DomainFqdn.Data)
	assert.False(t, got.GroupManagedServiceAccountUsed.Data)
	assert.False(t, got.GroupManagedServiceAccountUsed.IsNull())
}

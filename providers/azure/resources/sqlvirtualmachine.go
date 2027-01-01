// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	sqlvm "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/sqlvirtualmachine/armsqlvirtualmachine"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

const (
	sqlVMReadPermission         = "Microsoft.SqlVirtualMachine/sqlVirtualMachines/read"
	sqlVMListenerReadPermission = "Microsoft.SqlVirtualMachine/sqlVirtualMachineGroups/availabilityGroupListeners/read"
)

func (a *mqlAzureSubscription) sqlVirtualMachine() (*mqlAzureSubscriptionSqlVirtualMachineService, error) {
	svc, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineService, map[string]*llx.RawData{
		"subscriptionId": llx.StringData(a.SubscriptionId.Data),
	})
	if err != nil {
		return nil, err
	}
	return svc.(*mqlAzureSubscriptionSqlVirtualMachineService), nil
}

func initAzureSubscriptionSqlVirtualMachineService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, err := azureConn(runtime)
	if err != nil {
		return nil, nil, err
	}
	args["subscriptionId"] = llx.StringData(conn.SubId())
	return args, nil, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineService) id() (string, error) {
	return ResourceAzureSubscriptionSqlVirtualMachineService + "/" + a.SubscriptionId.Data, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineService) virtualMachines() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client, err := sqlvm.NewSQLVirtualMachinesClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	return listPagedWithPermission(a.MqlRuntime, &a.VirtualMachines, "SQL virtual machines",
		sqlVMReadPermission,
		client.NewListPager(nil),
		func(page sqlvm.SQLVirtualMachinesClientListResponse) []*sqlvm.SQLVirtualMachine { return page.Value },
		sqlVMToMql)
}

func (a *mqlAzureSubscriptionSqlVirtualMachineService) groups() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client, err := sqlvm.NewGroupsClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	return listPagedWithPermission(a.MqlRuntime, &a.Groups, "SQL virtual machine groups",
		"Microsoft.SqlVirtualMachine/sqlVirtualMachineGroups/read",
		client.NewListPager(nil),
		func(page sqlvm.GroupsClientListResponse) []*sqlvm.Group { return page.Value },
		sqlVMGroupToMql)
}

type mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineInternal struct {
	cacheSystemData any
	cacheVMID       string
	cacheGroupID    string
	cacheIdentityID string

	expandedLock sync.Mutex
	expanded     *sqlvm.Properties
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func sqlVMToMql(runtime *plugin.Runtime, vm *sqlvm.SQLVirtualMachine) (plugin.Resource, error) {
	p := orZero(vm.Properties)
	res, err := CreateResource(runtime, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachine, map[string]*llx.RawData{
		"id":                      llx.StringDataPtr(vm.ID),
		"name":                    llx.StringDataPtr(vm.Name),
		"location":                llx.StringDataPtr(vm.Location),
		"tags":                    llx.MapData(convert.PtrMapStrToInterface(vm.Tags), types.String),
		"provisioningState":       llx.StringDataPtr(p.ProvisioningState),
		"osType":                  llx.StringDataPtr(stringEnumPtr(p.OSType)),
		"sqlImageOffer":           llx.StringDataPtr(p.SQLImageOffer),
		"sqlImageSku":             llx.StringDataPtr(stringEnumPtr(p.SQLImageSKU)),
		"licenseType":             llx.StringDataPtr(stringEnumPtr(p.SQLServerLicenseType)),
		"automaticUpgradeEnabled": llx.BoolDataPtr(p.EnableAutomaticUpgrade),
		"leastPrivilegeMode":      llx.StringDataPtr(stringEnumPtr(p.LeastPrivilegeMode)),
		"additionalVmPatch":       llx.StringDataPtr(stringEnumPtr(p.AdditionalVMPatch)),
		"clusterStaticIp":         llx.StringDataPtr(p.WsfcStaticIP),
		"managedIdentityType":     llx.StringDataPtr(stringEnumPtr(orZero(p.VirtualMachineIdentitySettings).Type)),
	})
	if err != nil {
		return nil, err
	}
	mqlVM := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine)
	mqlVM.cacheVMID = convert.ToValue(p.VirtualMachineResourceID)
	mqlVM.cacheGroupID = convert.ToValue(p.SQLVirtualMachineGroupResourceID)
	mqlVM.cacheIdentityID = convert.ToValue(orZero(p.VirtualMachineIdentitySettings).ResourceID)
	mqlVM.cacheSystemData, err = convert.JsonToDict(vm.SystemData)
	return mqlVM, err
}

// expandedProperties reads the machine with its settings. The list leaves the
// backup, patching, assessment, key vault and server settings out, and a plain
// read does too: they come back only when the read asks to expand them.
//
// The response is kept for the other settings of the same machine. It can hold
// no secrets: Azure never returns the write-only password and key properties.
func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) expandedProperties() (*sqlvm.Properties, error) {
	a.expandedLock.Lock()
	defer a.expandedLock.Unlock()
	if a.expanded != nil {
		return a.expanded, nil
	}
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	name, err := resourceID.Component("sqlVirtualMachines")
	if err != nil {
		return nil, err
	}
	client, err := sqlvm.NewSQLVirtualMachinesClient(resourceID.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	expand := "*"
	resp, err := client.Get(context.Background(), resourceID.ResourceGroup, name, &sqlvm.SQLVirtualMachinesClientGetOptions{Expand: &expand})
	if err != nil {
		return nil, classifyAzureRefusal(err, sqlVMReadPermission)
	}
	a.expanded = orZero(resp.Properties)
	return a.expanded, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) vm() (*mqlAzureSubscriptionComputeServiceVm, error) {
	if a.cacheVMID == "" {
		a.Vm.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionComputeServiceVm, map[string]*llx.RawData{"id": llx.StringData(a.cacheVMID)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionComputeServiceVm), nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) managedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return userAssignedIdentityRef(a.MqlRuntime, a.cacheIdentityID, &a.ManagedIdentity)
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) group() (*mqlAzureSubscriptionSqlVirtualMachineServiceGroup, error) {
	if a.cacheGroupID == "" {
		a.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	_, res, err := initFromServiceList(a.MqlRuntime, map[string]*llx.RawData{"id": llx.StringData(a.cacheGroupID)},
		ResourceAzureSubscriptionSqlVirtualMachineService, (*mqlAzureSubscriptionSqlVirtualMachineService).GetGroups, ResourceAzureSubscriptionSqlVirtualMachineServiceGroup)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionSqlVirtualMachineServiceGroup), nil
}

// sqlVMByID resolves a SQL virtual machine from the subscription's list. An
// empty ID sets field to null.
func sqlVMByID(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine]) (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	_, res, err := initFromServiceList(runtime, map[string]*llx.RawData{"id": llx.StringData(id)},
		ResourceAzureSubscriptionSqlVirtualMachineService, (*mqlAzureSubscriptionSqlVirtualMachineService).GetVirtualMachines, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachine)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine), nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) backupConfiguration() (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedBackup, error) {
	props, err := a.expandedProperties()
	if err != nil {
		return nil, err
	}
	s := props.AutoBackupSettings
	if s == nil {
		a.BackupConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedBackup, map[string]*llx.RawData{
		"__id":                     llx.StringData(a.Id.Data + "/backupConfiguration"),
		"enabled":                  llx.BoolDataPtr(s.Enable),
		"encryptionEnabled":        llx.BoolDataPtr(s.EnableEncryption),
		"systemDatabasesIncluded":  llx.BoolDataPtr(s.BackupSystemDbs),
		"scheduleType":             llx.StringDataPtr(stringEnumPtr(s.BackupScheduleType)),
		"fullBackupFrequency":      llx.StringDataPtr(stringEnumPtr(s.FullBackupFrequency)),
		"daysOfWeek":               llx.ArrayData(enumSliceToInterface(s.DaysOfWeek), types.String),
		"fullBackupStartHour":      llx.IntDataPtr(s.FullBackupStartTime),
		"fullBackupWindowHours":    llx.IntDataPtr(s.FullBackupWindowHours),
		"logBackupIntervalMinutes": llx.IntDataPtr(s.LogBackupFrequency),
		"retentionDays":            llx.IntDataPtr(s.RetentionPeriod),
		"storageContainerName":     llx.StringDataPtr(s.StorageContainerName),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedBackup)
	settings.cacheStorageAccountName = storageAccountNameFromURL(convert.ToValue(s.StorageAccountURL))
	return settings, nil
}

type mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedBackupInternal struct {
	cacheStorageAccountName string
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedBackup) storageAccount() (*mqlAzureSubscriptionStorageServiceAccount, error) {
	if a.cacheStorageAccountName != "" {
		account, err := storageAccountByName(a.MqlRuntime, a.cacheStorageAccountName)
		if err != nil || account != nil {
			return account, err
		}
	}
	a.StorageAccount.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) patchingConfiguration() (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedPatching, error) {
	props, err := a.expandedProperties()
	if err != nil {
		return nil, err
	}
	s := props.AutoPatchingSettings
	if s == nil {
		a.PatchingConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedPatching, map[string]*llx.RawData{
		"__id":                             llx.StringData(a.Id.Data + "/patchingConfiguration"),
		"enabled":                          llx.BoolDataPtr(s.Enable),
		"dayOfWeek":                        llx.StringDataPtr(stringEnumPtr(s.DayOfWeek)),
		"maintenanceWindowStartHour":       llx.IntDataPtr(s.MaintenanceWindowStartingHour),
		"maintenanceWindowDurationMinutes": llx.IntDataPtr(s.MaintenanceWindowDuration),
		"additionalVmPatch":                llx.StringDataPtr(stringEnumPtr(s.AdditionalVMPatch)),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAutomatedPatching)
	return settings, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) assessmentConfiguration() (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAssessment, error) {
	props, err := a.expandedProperties()
	if err != nil {
		return nil, err
	}
	s := props.AssessmentSettings
	if s == nil {
		a.AssessmentConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAssessment, map[string]*llx.RawData{
		"__id":              llx.StringData(a.Id.Data + "/assessmentConfiguration"),
		"enabled":           llx.BoolDataPtr(s.Enable),
		"scheduleEnabled":   llx.BoolDataPtr(orZero(s.Schedule).Enable),
		"dayOfWeek":         llx.StringDataPtr(stringEnumPtr(orZero(s.Schedule).DayOfWeek)),
		"startTime":         llx.StringDataPtr(orZero(s.Schedule).StartTime),
		"weeklyInterval":    llx.IntDataPtr(orZero(s.Schedule).WeeklyInterval),
		"monthlyOccurrence": llx.IntDataPtr(orZero(s.Schedule).MonthlyOccurrence),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineAssessment)
	return settings, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) keyVaultConfiguration() (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineKeyVaultIntegration, error) {
	props, err := a.expandedProperties()
	if err != nil {
		return nil, err
	}
	s := props.KeyVaultCredentialSettings
	if s == nil {
		a.KeyVaultConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachineKeyVaultIntegration, map[string]*llx.RawData{
		"__id":                 llx.StringData(a.Id.Data + "/keyVaultConfiguration"),
		"enabled":              llx.BoolDataPtr(s.Enable),
		"credentialName":       llx.StringDataPtr(s.CredentialName),
		"servicePrincipalName": llx.StringDataPtr(s.ServicePrincipalName),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineKeyVaultIntegration)
	settings.cacheVaultName = keyVaultNameFromVaultURL(convert.ToValue(s.AzureKeyVaultURL))
	return settings, nil
}

type mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineKeyVaultIntegrationInternal struct {
	cacheVaultName string
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineKeyVaultIntegration) vault() (*mqlAzureSubscriptionKeyVaultServiceVault, error) {
	return keyVaultByName(a.MqlRuntime, a.cacheVaultName, &a.Vault)
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) connectivityConfiguration() (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineConnectivity, error) {
	props, err := a.expandedProperties()
	if err != nil {
		return nil, err
	}
	s := orZero(props.ServerConfigurationsManagementSettings).SQLConnectivityUpdateSettings
	if s == nil {
		a.ConnectivityConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachineConnectivity, map[string]*llx.RawData{
		"__id":             llx.StringData(a.Id.Data + "/connectivityConfiguration"),
		"connectivityType": llx.StringDataPtr(stringEnumPtr(s.ConnectivityType)),
		"port":             llx.IntDataPtr(s.Port),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineConnectivity)
	return settings, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine) instanceConfiguration() (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineInstanceSettings, error) {
	props, err := a.expandedProperties()
	if err != nil {
		return nil, err
	}
	s := orZero(props.ServerConfigurationsManagementSettings).SQLInstanceSettings
	if s == nil {
		a.InstanceConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineServiceVirtualMachineInstanceSettings, map[string]*llx.RawData{
		"__id":                             llx.StringData(a.Id.Data + "/instanceConfiguration"),
		"collation":                        llx.StringDataPtr(s.Collation),
		"maxDegreeOfParallelism":           llx.IntDataPtr(s.MaxDop),
		"minServerMemoryMb":                llx.IntDataPtr(s.MinServerMemoryMB),
		"maxServerMemoryMb":                llx.IntDataPtr(s.MaxServerMemoryMB),
		"instantFileInitializationEnabled": llx.BoolDataPtr(s.IsIfiEnabled),
		"lockPagesInMemoryEnabled":         llx.BoolDataPtr(s.IsLpimEnabled),
		"optimizeForAdHocWorkloadsEnabled": llx.BoolDataPtr(s.IsOptimizeForAdHocWorkloadsEnabled),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachineInstanceSettings)
	return settings, nil
}

type mqlAzureSubscriptionSqlVirtualMachineServiceGroupInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroup) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroup) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func sqlVMGroupToMql(runtime *plugin.Runtime, g *sqlvm.Group) (plugin.Resource, error) {
	p := orZero(g.Properties)
	domain := orZero(p.WsfcDomainProfile)
	res, err := CreateResource(runtime, ResourceAzureSubscriptionSqlVirtualMachineServiceGroup, map[string]*llx.RawData{
		"id":                             llx.StringDataPtr(g.ID),
		"name":                           llx.StringDataPtr(g.Name),
		"location":                       llx.StringDataPtr(g.Location),
		"tags":                           llx.MapData(convert.PtrMapStrToInterface(g.Tags), types.String),
		"provisioningState":              llx.StringDataPtr(p.ProvisioningState),
		"sqlImageOffer":                  llx.StringDataPtr(p.SQLImageOffer),
		"sqlImageSku":                    llx.StringDataPtr(stringEnumPtr(p.SQLImageSKU)),
		"scaleType":                      llx.StringDataPtr(stringEnumPtr(p.ScaleType)),
		"clusterManagerType":             llx.StringDataPtr(stringEnumPtr(p.ClusterManagerType)),
		"clusterConfiguration":           llx.StringDataPtr(stringEnumPtr(p.ClusterConfiguration)),
		"clusterSubnetType":              llx.StringDataPtr(stringEnumPtr(domain.ClusterSubnetType)),
		"domainFqdn":                     llx.StringDataPtr(domain.DomainFqdn),
		"organizationalUnitPath":         llx.StringDataPtr(domain.OuPath),
		"clusterBootstrapAccount":        llx.StringDataPtr(domain.ClusterBootstrapAccount),
		"clusterOperatorAccount":         llx.StringDataPtr(domain.ClusterOperatorAccount),
		"sqlServiceAccount":              llx.StringDataPtr(domain.SQLServiceAccount),
		"groupManagedServiceAccountUsed": llx.BoolDataPtr(domain.IsSQLServiceAccountGmsa),
		"fileShareWitnessPath":           llx.StringDataPtr(domain.FileShareWitnessPath),
	})
	if err != nil {
		return nil, err
	}
	group := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceGroup)
	group.cacheSystemData, err = convert.JsonToDict(g.SystemData)
	return group, err
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroup) virtualMachines() ([]any, error) {
	subscriptionID, _ := resourceGroupNameOf(a.Id.Data)
	svc, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineService, map[string]*llx.RawData{"subscriptionId": llx.StringData(subscriptionID)})
	if err != nil {
		return nil, err
	}
	vms := svc.(*mqlAzureSubscriptionSqlVirtualMachineService).GetVirtualMachines()
	if vms.Error != nil {
		return nil, vms.Error
	}
	return sqlVMsOfGroup(vms.Data, a.Id.Data), nil
}

// sqlVMsOfGroup returns the machines that name the group with the given ARM ID.
// ARM IDs are case-insensitive.
func sqlVMsOfGroup(vms []any, groupID string) []any {
	res := []any{}
	for _, v := range vms {
		if vm, ok := v.(*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine); ok && strings.EqualFold(vm.cacheGroupID, groupID) {
			res = append(res, vm)
		}
	}
	return res
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroup) availabilityGroupListeners() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	group, err := resourceID.Component("sqlVirtualMachineGroups")
	if err != nil {
		return nil, err
	}
	client, err := sqlvm.NewAvailabilityGroupListenersClient(resourceID.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	return listPagedWithPermission(a.MqlRuntime, &a.AvailabilityGroupListeners, "availability group listeners",
		sqlVMListenerReadPermission,
		client.NewListByGroupPager(resourceID.ResourceGroup, group, nil),
		func(page sqlvm.AvailabilityGroupListenersClientListByGroupResponse) []*sqlvm.AvailabilityGroupListener {
			return page.Value
		},
		sqlVMListenerToMql)
}

type mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListener) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListener) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func sqlVMListenerToMql(runtime *plugin.Runtime, l *sqlvm.AvailabilityGroupListener) (plugin.Resource, error) {
	p := orZero(l.Properties)
	endpoints := []any{}
	for i, e := range sqlVMListenerEndpoints(p) {
		res, err := CreateResource(runtime, ResourceAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpoint, map[string]*llx.RawData{
			"__id":             llx.StringData(fmt.Sprintf("%s/endpoints/%d", convert.ToValue(l.ID), i)),
			"privateIpAddress": llx.StringDataPtr(e.privateIP),
			"probePort":        llx.IntDataPtr(e.probePort),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpoint).cacheEndpoint = e
		endpoints = append(endpoints, res)
	}
	res, err := CreateResource(runtime, ResourceAzureSubscriptionSqlVirtualMachineServiceGroupListener, map[string]*llx.RawData{
		"id":                    llx.StringDataPtr(l.ID),
		"name":                  llx.StringDataPtr(l.Name),
		"availabilityGroupName": llx.StringDataPtr(p.AvailabilityGroupName),
		"port":                  llx.IntDataPtr(p.Port),
		"provisioningState":     llx.StringDataPtr(p.ProvisioningState),
		"endpoints":             llx.ArrayData(endpoints, types.Resource(ResourceAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpoint)),
	})
	if err != nil {
		return nil, err
	}
	listener := res.(*mqlAzureSubscriptionSqlVirtualMachineServiceGroupListener)
	listener.cacheSystemData, err = convert.JsonToDict(l.SystemData)
	return listener, err
}

// sqlVMListenerEndpoint is one address of a listener. Azure reports them in
// two lists, one for listeners behind a load balancer and one for listeners
// that span several subnets.
type sqlVMListenerEndpoint struct {
	privateIP      *string
	probePort      *int32
	subnetID       *string
	loadBalancerID string
	publicIPID     string
	vmIDs          []string
}

func sqlVMListenerEndpoints(p *sqlvm.AvailabilityGroupListenerProperties) []sqlVMListenerEndpoint {
	res := []sqlVMListenerEndpoint{}
	for _, c := range p.LoadBalancerConfigurations {
		if c == nil {
			continue
		}
		ip := orZero(c.PrivateIPAddress)
		res = append(res, sqlVMListenerEndpoint{
			privateIP:      ip.IPAddress,
			probePort:      c.ProbePort,
			subnetID:       ip.SubnetResourceID,
			loadBalancerID: convert.ToValue(c.LoadBalancerResourceID),
			publicIPID:     convert.ToValue(c.PublicIPAddressResourceID),
			vmIDs:          anyStrings(strPtrsToAny(c.SQLVirtualMachineInstances)),
		})
	}
	for _, c := range p.MultiSubnetIPConfigurations {
		if c == nil {
			continue
		}
		ip := orZero(c.PrivateIPAddress)
		res = append(res, sqlVMListenerEndpoint{
			privateIP: ip.IPAddress,
			subnetID:  ip.SubnetResourceID,
			vmIDs:     anyStrings(strPtrsToAny([]*string{c.SQLVirtualMachineInstance})),
		})
	}
	return res
}

type mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpointInternal struct {
	cacheEndpoint sqlVMListenerEndpoint
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpoint) subnet() (*mqlAzureSubscriptionNetworkServiceSubnet, error) {
	return resolveDelegatedSubnet(a.MqlRuntime, a.cacheEndpoint.subnetID, &a.Subnet)
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpoint) loadBalancer() (*mqlAzureSubscriptionNetworkServiceLoadBalancer, error) {
	if a.cacheEndpoint.loadBalancerID == "" {
		a.LoadBalancer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	_, res, err := initFromServiceList(a.MqlRuntime, map[string]*llx.RawData{"id": llx.StringData(a.cacheEndpoint.loadBalancerID)},
		ResourceAzureSubscriptionNetworkService, (*mqlAzureSubscriptionNetworkService).GetLoadBalancers,
		ResourceAzureSubscriptionNetworkServiceLoadBalancer)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionNetworkServiceLoadBalancer), nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpoint) publicIpAddress() (*mqlAzureSubscriptionNetworkServiceIpAddress, error) {
	if a.cacheEndpoint.publicIPID == "" {
		a.PublicIpAddress.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionNetworkServiceIpAddress, map[string]*llx.RawData{"id": llx.StringData(a.cacheEndpoint.publicIPID)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionNetworkServiceIpAddress), nil
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerEndpoint) virtualMachines() ([]any, error) {
	res := []any{}
	for _, id := range a.cacheEndpoint.vmIDs {
		var field plugin.TValue[*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine]
		vm, err := sqlVMByID(a.MqlRuntime, id, &field)
		if err != nil {
			return nil, err
		}
		if vm != nil {
			res = append(res, vm)
		}
	}
	return res, nil
}

// replicas reads the listener with its availability group configuration, which
// the list leaves out.
func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListener) replicas() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	group, err := resourceID.Component("sqlVirtualMachineGroups")
	if err != nil {
		return nil, err
	}
	name, err := resourceID.Component("availabilityGroupListeners")
	if err != nil {
		return nil, err
	}
	client, err := sqlvm.NewAvailabilityGroupListenersClient(resourceID.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	expand := "*"
	resp, err := client.Get(context.Background(), resourceID.ResourceGroup, group, name, &sqlvm.AvailabilityGroupListenersClientGetOptions{Expand: &expand})
	if err != nil {
		return nil, classifyAzureRefusal(err, sqlVMListenerReadPermission)
	}
	res := []any{}
	for i, r := range orZero(orZero(resp.Properties).AvailabilityGroupConfiguration).Replicas {
		if r == nil {
			continue
		}
		replica, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionSqlVirtualMachineServiceGroupListenerReplica, map[string]*llx.RawData{
			"__id":              llx.StringData(fmt.Sprintf("%s/replicas/%d", a.Id.Data, i)),
			"role":              llx.StringDataPtr(stringEnumPtr(r.Role)),
			"commitMode":        llx.StringDataPtr(stringEnumPtr(r.Commit)),
			"failoverMode":      llx.StringDataPtr(stringEnumPtr(r.Failover)),
			"readableSecondary": llx.StringDataPtr(stringEnumPtr(r.ReadableSecondary)),
		})
		if err != nil {
			return nil, err
		}
		replica.(*mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerReplica).cacheVMID = convert.ToValue(r.SQLVirtualMachineInstanceID)
		res = append(res, replica)
	}
	return res, nil
}

type mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerReplicaInternal struct {
	cacheVMID string
}

func (a *mqlAzureSubscriptionSqlVirtualMachineServiceGroupListenerReplica) virtualMachine() (*mqlAzureSubscriptionSqlVirtualMachineServiceVirtualMachine, error) {
	return sqlVMByID(a.MqlRuntime, a.cacheVMID, &a.VirtualMachine)
}

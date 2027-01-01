// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	hybridcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/hybridcompute/armhybridcompute/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAzureSubscriptionComputeService) hybridMachines() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)

	ctx := context.Background()
	token := conn.Token()
	subId := a.SubscriptionId.Data

	client, err := hybridcompute.NewMachinesClient(subId, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListBySubscriptionPager(nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureNotConfigured(err) {
				log.Warn().Err(err).Msg("could not list azure hybridMachines, returning partial results")
				return res, nil
			}
			return nil, err
		}
		for _, m := range page.Value {
			if m == nil {
				continue
			}

			properties, err := convert.JsonToDict(m.Properties)
			if err != nil {
				return nil, err
			}
			systemDataDict, err := convert.JsonToDict(m.SystemData)
			if err != nil {
				return nil, err
			}

			var (
				status                                                                               *string
				lastStatusChange                                                                     *time.Time
				agentVersion, osName, osSku, osEdition, osVersion, osType                            *string
				displayName, machineFqdn, dnsFqdn, domainName, adFqdn                                *string
				vmID, vmUUID, provisioningState, parentClusterResourceID, privateLinkScopeResourceID *string
				cloudMetadataDict, licenseProfileDict                                                map[string]any
				detectedProperties                                                                   map[string]any
				identityKeyStore, statusReason, tpmEkCertificate                                     *string
				firmwareType, firmwareSerialNumber                                                   *string
				numberOfCPUSockets, totalPhysicalMemoryInBytes                                       *int64
				processorsDict, disksDict                                                            []any
			)

			if p := m.Properties; p != nil {
				lastStatusChange = p.LastStatusChange
				status = stringEnumPtr(p.Status)
				agentVersion = p.AgentVersion
				osName = p.OSName
				osSku = p.OSSKU
				osEdition = p.OSEdition
				osVersion = p.OSVersion
				osType = p.OSType
				displayName = p.DisplayName
				machineFqdn = p.MachineFqdn
				dnsFqdn = p.DNSFqdn
				domainName = p.DomainName
				adFqdn = p.AdFqdn
				vmID = p.VMID
				vmUUID = p.VMUUID
				provisioningState = p.ProvisioningState
				parentClusterResourceID = p.ParentClusterResourceID
				privateLinkScopeResourceID = p.PrivateLinkScopeResourceID

				identityKeyStore = stringEnumPtr(p.IdentityKeyStore)
				statusReason = stringEnumPtr(p.StatusReason)
				tpmEkCertificate = p.TpmEkCertificate

				if fw := p.FirmwareProfile; fw != nil {
					firmwareType = fw.Type
					firmwareSerialNumber = fw.SerialNumber
				}

				if hw := p.HardwareProfile; hw != nil {
					if hw.NumberOfCPUSockets != nil {
						v := int64(*hw.NumberOfCPUSockets)
						numberOfCPUSockets = &v
					}
					totalPhysicalMemoryInBytes = hw.TotalPhysicalMemoryInBytes
					processorsDict, err = convert.JsonToDictSlice(hw.Processors)
					if err != nil {
						return nil, err
					}
				}

				if sp := p.StorageProfile; sp != nil {
					disksDict, err = convert.JsonToDictSlice(sp.Disks)
					if err != nil {
						return nil, err
					}
				}

				cloudMetadataDict, err = convert.JsonToDict(p.CloudMetadata)
				if err != nil {
					return nil, err
				}
				licenseProfileDict, err = convert.JsonToDict(p.LicenseProfile)
				if err != nil {
					return nil, err
				}

				if p.DetectedProperties != nil {
					detectedProperties = make(map[string]any, len(p.DetectedProperties))
					for k, v := range p.DetectedProperties {
						if v != nil {
							detectedProperties[k] = *v
						} else {
							detectedProperties[k] = ""
						}
					}
				}
			}

			var id *string
			if m.ID != nil {
				normalized := strings.ToLower(*m.ID)
				id = &normalized
			}

			machineArgs := map[string]*llx.RawData{
				"id":                         llx.StringDataPtr(id),
				"name":                       llx.StringDataPtr(m.Name),
				"location":                   llx.StringDataPtr(m.Location),
				"tags":                       llx.MapData(convert.PtrMapStrToInterface(m.Tags), types.String),
				"type":                       llx.StringDataPtr(m.Type),
				"status":                     llx.StringDataPtr(status),
				"lastStatusChange":           llx.TimeDataPtr(lastStatusChange),
				"agentVersion":               llx.StringDataPtr(agentVersion),
				"osName":                     llx.StringDataPtr(osName),
				"osSku":                      llx.StringDataPtr(osSku),
				"osEdition":                  llx.StringDataPtr(osEdition),
				"osVersion":                  llx.StringDataPtr(osVersion),
				"osType":                     llx.StringDataPtr(osType),
				"displayName":                llx.StringDataPtr(displayName),
				"machineFqdn":                llx.StringDataPtr(machineFqdn),
				"dnsFqdn":                    llx.StringDataPtr(dnsFqdn),
				"domainName":                 llx.StringDataPtr(domainName),
				"adFqdn":                     llx.StringDataPtr(adFqdn),
				"vmId":                       llx.StringDataPtr(vmID),
				"vmUuid":                     llx.StringDataPtr(vmUUID),
				"provisioningState":          llx.StringDataPtr(provisioningState),
				"parentClusterResourceId":    llx.StringDataPtr(parentClusterResourceID),
				"privateLinkScopeResourceId": llx.StringDataPtr(privateLinkScopeResourceID),
				"identityKeyStore":           llx.StringDataPtr(identityKeyStore),
				"tpmEkCertificate":           llx.StringDataPtr(tpmEkCertificate),
				"statusReason":               llx.StringDataPtr(statusReason),
				"firmwareType":               llx.StringDataPtr(firmwareType),
				"firmwareSerialNumber":       llx.StringDataPtr(firmwareSerialNumber),
				"numberOfCpuSockets":         llx.IntDataPtr(numberOfCPUSockets),
				"totalPhysicalMemoryInBytes": llx.IntDataPtr(totalPhysicalMemoryInBytes),
				"processors":                 llx.ArrayData(processorsDict, types.Dict),
				"disks":                      llx.ArrayData(disksDict, types.Dict),
				"detectedProperties":         llx.MapData(detectedProperties, types.String),
				"cloudMetadata":              llx.DictData(cloudMetadataDict),
				"licenseProfile":             llx.DictData(licenseProfileDict),
				"properties":                 llx.DictData(properties),
			}
			var agentConfig *hybridcompute.AgentConfiguration
			if m.Properties != nil {
				agentConfig = m.Properties.AgentConfiguration
			}
			maps.Copy(machineArgs, hybridAgentConfigArgs(agentConfig))
			mgmt := hybridMachineManagementFields(m)
			machineArgs["kind"] = llx.StringDataPtr(mgmt.kind)
			machineArgs["identityType"] = llx.StringDataPtr(mgmt.identityType)
			machineArgs["principalId"] = llx.StringDataPtr(mgmt.principalID)
			machineArgs["patchMode"] = llx.StringDataPtr(mgmt.patchMode)
			machineArgs["assessmentMode"] = llx.StringDataPtr(mgmt.assessmentMode)
			machineArgs["hotpatchEnabled"] = llx.BoolDataPtr(mgmt.hotpatchEnabled)
			machineArgs["agentAutoUpgradeEnabled"] = llx.BoolDataPtr(mgmt.agentAutoUpgradeEnabled)
			machineArgs["mssqlDiscovered"] = llx.BoolDataPtr(mgmt.mssqlDiscovered)
			mqlMachine, err := CreateResource(a.MqlRuntime, "azure.subscription.computeService.hybridMachine", machineArgs)
			if err != nil {
				return nil, err
			}
			mqlMachine.(*mqlAzureSubscriptionComputeServiceHybridMachine).cacheSystemData = systemDataDict
			mqlMachine.(*mqlAzureSubscriptionComputeServiceHybridMachine).cacheIdentityTenantId = convert.ToValue(mgmt.tenantID)
			res = append(res, mqlMachine)
		}
	}

	return res, nil
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachine) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachineExtension) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachine) extensions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	// id is pre-normalized to lowercase by the lister (see hybridMachines), so
	// downstream ARM lookups via Component("machines") receive a lowercase name.
	// ARM is case-insensitive on resource names, so this is safe.
	id := a.Id.Data
	resourceID, err := ParseResourceID(id)
	if err != nil {
		return nil, err
	}

	machineName, err := resourceID.Component("machines")
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	token := conn.Token()

	client, err := hybridcompute.NewMachineExtensionsClient(resourceID.SubscriptionID, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(resourceID.ResourceGroup, machineName, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureNotConfigured(err) {
				log.Warn().Err(err).Msg("could not list azure extensions, returning partial results")
				return res, nil
			}
			return nil, err
		}
		for _, ext := range page.Value {
			if ext == nil {
				continue
			}
			mqlExt, err := hybridMachineExtensionToMql(a.MqlRuntime, ext)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlExt)
		}
	}

	return res, nil
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachine) vmApplications() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	machine, err := resourceID.Component("machines")
	if err != nil {
		return nil, err
	}
	client, err := hybridcompute.NewVMApplicationsClient(resourceID.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	return listPagedWithPermission(a.MqlRuntime, &a.VmApplications, "Arc VM applications",
		"Microsoft.HybridCompute/machines/applications/read",
		client.NewListPager(resourceID.ResourceGroup, machine, nil),
		func(page hybridcompute.VMApplicationsClientListResponse) []*hybridcompute.VMApplication {
			return page.Value
		},
		hybridMachineApplicationToMql)
}

type mqlAzureSubscriptionComputeServiceHybridMachineVmApplicationInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachineVmApplication) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachineVmApplication) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func hybridMachineApplicationToMql(runtime *plugin.Runtime, app *hybridcompute.VMApplication) (plugin.Resource, error) {
	p := orZero(app.Properties)
	// The configuration URI can carry a SAS token, so only its host is reported.
	configurationHost := llx.NilData
	if host := endpointHostname(convert.ToValue(p.ConfigurationReference)); host != "" {
		configurationHost = llx.StringData(host)
	}
	res, err := CreateResource(runtime, ResourceAzureSubscriptionComputeServiceHybridMachineVmApplication, map[string]*llx.RawData{
		"id":                              llx.StringDataPtr(app.ID),
		"name":                            llx.StringDataPtr(app.Name),
		"location":                        llx.StringDataPtr(app.Location),
		"tags":                            llx.MapData(convert.PtrMapStrToInterface(app.Tags), types.String),
		"galleryApplicationVersionId":     llx.StringDataPtr(p.PackageReferenceID),
		"sharedGalleryApplicationId":      llx.StringDataPtr(p.SharedGalleryApplicationID),
		"communityGalleryApplicationId":   llx.StringDataPtr(p.CommunityGalleryApplicationID),
		"configurationHost":               configurationHost,
		"order":                           llx.IntDataPtr(p.Order),
		"treatFailureAsDeploymentFailure": llx.BoolDataPtr(p.TreatFailureAsDeploymentFailure),
		"version":                         llx.StringDataPtr(orZero(p.InstanceView).Version),
		"result":                          llx.StringDataPtr(orZero(p.InstanceView).Result),
		"provisioningState":               llx.StringDataPtr(stringEnumPtr(p.ProvisioningState)),
	})
	if err != nil {
		return nil, err
	}
	mqlApp := res.(*mqlAzureSubscriptionComputeServiceHybridMachineVmApplication)
	mqlApp.cacheSystemData, err = convert.JsonToDict(app.SystemData)
	return mqlApp, err
}

func hybridMachineExtensionToMql(runtime *plugin.Runtime, ext *hybridcompute.MachineExtension) (*mqlAzureSubscriptionComputeServiceHybridMachineExtension, error) {
	var (
		publisher, extensionType, typeHandlerVersion, provisioningState, forceUpdateTag *string
		autoUpgradeMinorVersion, enableAutomaticUpgrade                                 *bool
		settingsDict, instanceViewDict                                                  map[string]any
	)
	if p := ext.Properties; p != nil {
		publisher = p.Publisher
		extensionType = p.Type
		typeHandlerVersion = p.TypeHandlerVersion
		provisioningState = p.ProvisioningState
		forceUpdateTag = p.ForceUpdateTag
		autoUpgradeMinorVersion = p.AutoUpgradeMinorVersion
		enableAutomaticUpgrade = p.EnableAutomaticUpgrade
		if p.Settings != nil {
			s, err := convert.JsonToDict(p.Settings)
			if err != nil {
				return nil, err
			}
			settingsDict = s
		}
		if p.InstanceView != nil {
			v, err := convert.JsonToDict(p.InstanceView)
			if err != nil {
				return nil, err
			}
			instanceViewDict = v
		}
	}
	systemData, err := convert.JsonToDict(ext.SystemData)
	if err != nil {
		return nil, err
	}
	mqlExt, err := CreateResource(runtime, "azure.subscription.computeService.hybridMachine.extension",
		map[string]*llx.RawData{
			"id":                      llx.StringDataPtr(ext.ID),
			"name":                    llx.StringDataPtr(ext.Name),
			"type":                    llx.StringDataPtr(ext.Type),
			"location":                llx.StringDataPtr(ext.Location),
			"tags":                    llx.MapData(convert.PtrMapStrToInterface(ext.Tags), types.String),
			"publisher":               llx.StringDataPtr(publisher),
			"extensionType":           llx.StringDataPtr(extensionType),
			"typeHandlerVersion":      llx.StringDataPtr(typeHandlerVersion),
			"autoUpgradeMinorVersion": llx.BoolDataPtr(autoUpgradeMinorVersion),
			"enableAutomaticUpgrade":  llx.BoolDataPtr(enableAutomaticUpgrade),
			"provisioningState":       llx.StringDataPtr(provisioningState),
			"settings":                llx.DictData(settingsDict),
			"forceUpdateTag":          llx.StringDataPtr(forceUpdateTag),
			"instanceView":            llx.DictData(instanceViewDict),
		})
	if err != nil {
		return nil, err
	}
	mqlExtension := mqlExt.(*mqlAzureSubscriptionComputeServiceHybridMachineExtension)
	mqlExtension.cacheSystemData = systemData
	return mqlExtension, nil
}

type mqlAzureSubscriptionComputeServiceHybridMachineInternal struct {
	cacheSystemData       any
	cacheIdentityTenantId string
}

// hybridMachineManagement holds the machine's identity, patch, and agent
// upgrade settings.
type hybridMachineManagement struct {
	kind                    *string
	identityType            *string
	principalID             *string
	tenantID                *string
	patchMode               *string
	assessmentMode          *string
	hotpatchEnabled         *bool
	agentAutoUpgradeEnabled *bool
	mssqlDiscovered         *bool
}

// hybridMachineManagementFields reads the machine's identity, patch settings,
// agent upgrade setting, and SQL Server discovery flag. Patch settings live
// under the Windows or the Linux OS profile, whichever the machine has.
func hybridMachineManagementFields(m *hybridcompute.Machine) hybridMachineManagement {
	var res hybridMachineManagement
	if m == nil {
		return res
	}
	res.kind = stringEnumPtr(m.Kind)
	if id := m.Identity; id != nil {
		res.identityType = stringEnumPtr(id.Type)
		res.principalID = id.PrincipalID
		res.tenantID = id.TenantID
	}
	p := m.Properties
	if p == nil {
		return res
	}
	res.mssqlDiscovered = parseAgentBool(p.MssqlDiscovered)
	if p.AgentUpgrade != nil {
		res.agentAutoUpgradeEnabled = p.AgentUpgrade.EnableAutomaticUpgrade
	}
	var patch *hybridcompute.PatchSettings
	if osp := p.OSProfile; osp != nil {
		if osp.WindowsConfiguration != nil && osp.WindowsConfiguration.PatchSettings != nil {
			patch = osp.WindowsConfiguration.PatchSettings
		} else if osp.LinuxConfiguration != nil {
			patch = osp.LinuxConfiguration.PatchSettings
		}
	}
	if patch != nil {
		res.patchMode = stringEnumPtr(patch.PatchMode)
		res.assessmentMode = stringEnumPtr(patch.AssessmentMode)
		res.hotpatchEnabled = patch.EnableHotpatching
	}
	return res
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachine) systemAssignedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return newSystemAssignedManagedIdentity(a.MqlRuntime, a.Id.Data, a.PrincipalId.Data, a.cacheIdentityTenantId, &a.SystemAssignedIdentity)
}

type mqlAzureSubscriptionComputeServiceHybridMachineExtensionInternal struct {
	cacheSystemData any
}

// initAzureSubscriptionComputeServiceHybridMachine resolves a single Arc
// machine by its ARM id. Called without arguments, as for a discovered
// azure-hybridcompute-machine asset, it takes the id from the asset.
func initAzureSubscriptionComputeServiceHybridMachine(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromServiceList(runtime, args,
		ResourceAzureSubscriptionComputeService,
		func(s *mqlAzureSubscriptionComputeService) *plugin.TValue[[]any] { return s.GetHybridMachines() },
		ResourceAzureSubscriptionComputeServiceHybridMachine)
}

// parseAgentBool reads the "true"/"false" strings the Connected Machine agent
// reports for its switches. Anything else, including an absent value, is nil.
func parseAgentBool(v *string) *bool {
	if v == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(*v)) {
	case "true":
		b := true
		return &b
	case "false":
		b := false
		return &b
	}
	return nil
}

// agentExtensionList renders the agent's extension allow or block list in the
// "publisher/type" form the agent itself is configured with.
func agentExtensionList(list []*hybridcompute.ConfigurationExtension) []any {
	res := []any{}
	for _, e := range list {
		if e == nil {
			continue
		}
		publisher := convert.ToValue(e.Publisher)
		typ := convert.ToValue(e.Type)
		if publisher == "" && typ == "" {
			continue
		}
		res = append(res, publisher+"/"+typ)
	}
	return res
}

// hybridAgentConfigArgs flattens the Connected Machine agent configuration
// onto the machine's args. The proxy URL loses any user information and query
// string, since a proxy URL can embed its password.
func hybridAgentConfigArgs(cfg *hybridcompute.AgentConfiguration) map[string]*llx.RawData {
	if cfg == nil {
		return map[string]*llx.RawData{
			"extensionsEnabled":         llx.NilData,
			"extensionsAllowList":       llx.ArrayData([]any{}, types.String),
			"extensionsBlockList":       llx.ArrayData([]any{}, types.String),
			"guestConfigurationEnabled": llx.NilData,
			"incomingConnectionsPorts":  llx.ArrayData([]any{}, types.String),
			"agentConfigMode":           llx.NilData,
			"proxyUrl":                  llx.NilData,
			"proxyBypass":               llx.ArrayData([]any{}, types.String),
		}
	}
	var proxyURL *string
	if cfg.ProxyURL != nil {
		clean, _ := stripURLCredentials(*cfg.ProxyURL)
		proxyURL = &clean
	}
	return map[string]*llx.RawData{
		"extensionsEnabled":         llx.BoolDataPtr(parseAgentBool(cfg.ExtensionsEnabled)),
		"extensionsAllowList":       llx.ArrayData(agentExtensionList(cfg.ExtensionsAllowList), types.String),
		"extensionsBlockList":       llx.ArrayData(agentExtensionList(cfg.ExtensionsBlockList), types.String),
		"guestConfigurationEnabled": llx.BoolDataPtr(parseAgentBool(cfg.GuestConfigurationEnabled)),
		"incomingConnectionsPorts":  llx.ArrayData(strPtrsToAny(cfg.IncomingConnectionsPorts), types.String),
		"agentConfigMode":           llx.StringDataPtr(stringEnumPtr(cfg.ConfigMode)),
		"proxyUrl":                  llx.StringDataPtr(proxyURL),
		"proxyBypass":               llx.ArrayData(strPtrsToAny(cfg.ProxyBypass), types.String),
	}
}

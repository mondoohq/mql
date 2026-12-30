// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

// taggedListedResource is a listed resource that carries its ARM tags.
type taggedListedResource interface {
	azureListedResource
	GetTags() *plugin.TValue[map[string]any]
}

// GetDataFunc returns the GetData the runtime of a connection with these
// filters uses.
//
// With a tag filter (--filters tag:<key>=<value>, exclude:tag:<key>=<value>),
// every list in tagFilteredLists reaches MQL narrowed to the entries the filter
// selects, the same rule discovery applies when it creates assets. Narrowing
// here, where a list leaves the provider, rather than in each lister means:
//
//   - A list cannot be forgotten. TestTagFilteredListsCoverTheSchema fails on
//     any subscription-level list of tagged resources missing from the registry.
//   - Go code keeps the whole list. A lookup that resolves a reference out of a
//     list (a VM's network interface, a cluster's registry) finds a resource
//     the filter left out, so a resource that passed the filter keeps its
//     references to the ones that did not.
//   - The filter belongs to the connection the query runs on. Under staged
//     discovery a discovered asset shares its parent's resource cache, and
//     with it every list the parent fetched; each runtime narrows with its own
//     connection's filters when it reads one.
func GetDataFunc(filters connection.GeneralDiscoveryFilters) func(plugin.Resource, string, map[string]*llx.RawData) *plugin.DataRes {
	if !filters.HasTags() {
		return GetData
	}
	return func(resource plugin.Resource, field string, args map[string]*llx.RawData) *plugin.DataRes {
		get, ok := tagFilteredLists[resource.MqlName()+"."+field]
		if !ok {
			return GetData(resource, field, args)
		}
		res := GetData(resource, field, args)
		if res.Error != "" || res.Data == nil {
			return res
		}
		list := get(resource)
		if !list.IsSet() || list.IsNull() || list.Error != nil {
			return res
		}
		narrowed := *list
		narrowed.Data = keepTagMatches(filters, list.Data)
		return narrowed.ToDataRes(types.Type(res.Data.Type))
	}
}

// keepTagMatches returns the entries of a list that pass the tag filters.
//
// Every entry type in tagFilteredLists sets its tags from the list call itself
// (TestTagFilteredListsSetTagsFromTheList), so this costs no API calls. An
// entry that carries no tags does not match an include filter.
func keepTagMatches(filters connection.GeneralDiscoveryFilters, list []any) []any {
	kept := make([]any, 0, len(list))
	for _, entry := range list {
		res, ok := entry.(taggedListedResource)
		if !ok || !filters.IsFilteredOutByTags(interfaceMapToStr(res.GetTags().Data)) {
			kept = append(kept, entry)
		}
	}
	return kept
}

// tagFilteredList adapts a list's typed getter for tagFilteredLists.
func tagFilteredList[S plugin.Resource](get func(S) *plugin.TValue[[]any]) func(plugin.Resource) *plugin.TValue[[]any] {
	return func(r plugin.Resource) *plugin.TValue[[]any] {
		return get(r.(S))
	}
}

// tagFilteredLists holds every list of tagged ARM resources on the
// subscription and its services, keyed as GetData looks fields up. A tag
// filter narrows each of them (GetDataFunc).
//
// TestTagFilteredListsCoverTheSchema derives the same set from azure.lr and
// fails when the two differ, so a new list of tagged resources has to be added
// here to pass.
var tagFilteredLists = map[string]func(plugin.Resource) *plugin.TValue[[]any]{
	"azure.subscription.aksService.clusters":                                 tagFilteredList((*mqlAzureSubscriptionAksService).GetClusters),
	"azure.subscription.apiManagementService.services":                       tagFilteredList((*mqlAzureSubscriptionApiManagementService).GetServices),
	"azure.subscription.appConfigurationService.configurationStores":         tagFilteredList((*mqlAzureSubscriptionAppConfigurationService).GetConfigurationStores),
	"azure.subscription.automationService.accounts":                          tagFilteredList((*mqlAzureSubscriptionAutomationService).GetAccounts),
	"azure.subscription.batchService.accounts":                               tagFilteredList((*mqlAzureSubscriptionBatchService).GetAccounts),
	"azure.subscription.botService.bots":                                     tagFilteredList((*mqlAzureSubscriptionBotService).GetBots),
	"azure.subscription.cacheService.redis":                                  tagFilteredList((*mqlAzureSubscriptionCacheService).GetRedis),
	"azure.subscription.cacheService.redisEnterpriseClusters":                tagFilteredList((*mqlAzureSubscriptionCacheService).GetRedisEnterpriseClusters),
	"azure.subscription.cloudDefenderService.easmWorkspaces":                 tagFilteredList((*mqlAzureSubscriptionCloudDefenderService).GetEasmWorkspaces),
	"azure.subscription.cloudDefenderService.securityAutomations":            tagFilteredList((*mqlAzureSubscriptionCloudDefenderService).GetSecurityAutomations),
	"azure.subscription.cognitiveServicesService.accounts":                   tagFilteredList((*mqlAzureSubscriptionCognitiveServicesService).GetAccounts),
	"azure.subscription.cognitiveServicesService.raiExternalSafetyProviders": tagFilteredList((*mqlAzureSubscriptionCognitiveServicesService).GetRaiExternalSafetyProviders),
	"azure.subscription.computeService.dedicatedHostGroups":                  tagFilteredList((*mqlAzureSubscriptionComputeService).GetDedicatedHostGroups),
	"azure.subscription.computeService.diskAccesses":                         tagFilteredList((*mqlAzureSubscriptionComputeService).GetDiskAccesses),
	"azure.subscription.computeService.diskEncryptionSets":                   tagFilteredList((*mqlAzureSubscriptionComputeService).GetDiskEncryptionSets),
	"azure.subscription.computeService.disks":                                tagFilteredList((*mqlAzureSubscriptionComputeService).GetDisks),
	"azure.subscription.computeService.galleries":                            tagFilteredList((*mqlAzureSubscriptionComputeService).GetGalleries),
	"azure.subscription.computeService.hybridMachines":                       tagFilteredList((*mqlAzureSubscriptionComputeService).GetHybridMachines),
	"azure.subscription.computeService.images":                               tagFilteredList((*mqlAzureSubscriptionComputeService).GetImages),
	"azure.subscription.computeService.proximityPlacementGroups":             tagFilteredList((*mqlAzureSubscriptionComputeService).GetProximityPlacementGroups),
	"azure.subscription.computeService.snapshots":                            tagFilteredList((*mqlAzureSubscriptionComputeService).GetSnapshots),
	"azure.subscription.computeService.vms":                                  tagFilteredList((*mqlAzureSubscriptionComputeService).GetVms),
	"azure.subscription.computeService.vmScaleSets":                          tagFilteredList((*mqlAzureSubscriptionComputeService).GetVmScaleSets),
	"azure.subscription.containerAppService.containerApps":                   tagFilteredList((*mqlAzureSubscriptionContainerAppService).GetContainerApps),
	"azure.subscription.containerAppService.jobs":                            tagFilteredList((*mqlAzureSubscriptionContainerAppService).GetJobs),
	"azure.subscription.containerAppService.managedEnvironments":             tagFilteredList((*mqlAzureSubscriptionContainerAppService).GetManagedEnvironments),
	"azure.subscription.containerAppService.sandboxGroups":                   tagFilteredList((*mqlAzureSubscriptionContainerAppService).GetSandboxGroups),
	"azure.subscription.containerInstanceService.containerGroupProfiles":     tagFilteredList((*mqlAzureSubscriptionContainerInstanceService).GetContainerGroupProfiles),
	"azure.subscription.containerInstanceService.containerGroups":            tagFilteredList((*mqlAzureSubscriptionContainerInstanceService).GetContainerGroups),
	"azure.subscription.containerInstanceService.nGroups":                    tagFilteredList((*mqlAzureSubscriptionContainerInstanceService).GetNGroups),
	"azure.subscription.containerInstanceService.sandboxGroups":              tagFilteredList((*mqlAzureSubscriptionContainerInstanceService).GetSandboxGroups),
	"azure.subscription.containerRegistryService.registries":                 tagFilteredList((*mqlAzureSubscriptionContainerRegistryService).GetRegistries),
	"azure.subscription.cosmosDbService.accounts":                            tagFilteredList((*mqlAzureSubscriptionCosmosDbService).GetAccounts),
	"azure.subscription.cosmosDbService.mongoClusters":                       tagFilteredList((*mqlAzureSubscriptionCosmosDbService).GetMongoClusters),
	"azure.subscription.cosmosDbService.postgresqlClusters":                  tagFilteredList((*mqlAzureSubscriptionCosmosDbService).GetPostgresqlClusters),
	"azure.subscription.dataBoxService.jobs":                                 tagFilteredList((*mqlAzureSubscriptionDataBoxService).GetJobs),
	"azure.subscription.databricksService.workspaces":                        tagFilteredList((*mqlAzureSubscriptionDatabricksService).GetWorkspaces),
	"azure.subscription.dataFactoryService.factories":                        tagFilteredList((*mqlAzureSubscriptionDataFactoryService).GetFactories),
	"azure.subscription.dataProtectionService.backupVaults":                  tagFilteredList((*mqlAzureSubscriptionDataProtectionService).GetBackupVaults),
	"azure.subscription.dataProtectionService.resourceGuards":                tagFilteredList((*mqlAzureSubscriptionDataProtectionService).GetResourceGuards),
	"azure.subscription.deployments":                                         tagFilteredList((*mqlAzureSubscription).GetDeployments),
	"azure.subscription.desktopVirtualizationService.hostPools":              tagFilteredList((*mqlAzureSubscriptionDesktopVirtualizationService).GetHostPools),
	"azure.subscription.dnsService.privateZones":                             tagFilteredList((*mqlAzureSubscriptionDnsService).GetPrivateZones),
	"azure.subscription.dnsService.zones":                                    tagFilteredList((*mqlAzureSubscriptionDnsService).GetZones),
	"azure.subscription.elasticSanService.elasticSans":                       tagFilteredList((*mqlAzureSubscriptionElasticSanService).GetElasticSans),
	"azure.subscription.eventGridService.domains":                            tagFilteredList((*mqlAzureSubscriptionEventGridService).GetDomains),
	"azure.subscription.eventGridService.namespaces":                         tagFilteredList((*mqlAzureSubscriptionEventGridService).GetNamespaces),
	"azure.subscription.eventGridService.systemTopics":                       tagFilteredList((*mqlAzureSubscriptionEventGridService).GetSystemTopics),
	"azure.subscription.eventGridService.topics":                             tagFilteredList((*mqlAzureSubscriptionEventGridService).GetTopics),
	"azure.subscription.eventHubService.namespaces":                          tagFilteredList((*mqlAzureSubscriptionEventHubService).GetNamespaces),
	"azure.subscription.fileSharesService.fileShares":                        tagFilteredList((*mqlAzureSubscriptionFileSharesService).GetFileShares),
	"azure.subscription.frontDoorService.profiles":                           tagFilteredList((*mqlAzureSubscriptionFrontDoorService).GetProfiles),
	"azure.subscription.frontDoorService.wafPolicies":                        tagFilteredList((*mqlAzureSubscriptionFrontDoorService).GetWafPolicies),
	"azure.subscription.functionsService.functionApps":                       tagFilteredList((*mqlAzureSubscriptionFunctionsService).GetFunctionApps),
	"azure.subscription.healthBotService.bots":                               tagFilteredList((*mqlAzureSubscriptionHealthBotService).GetBots),
	"azure.subscription.iotService.iotHubs":                                  tagFilteredList((*mqlAzureSubscriptionIotService).GetIotHubs),
	"azure.subscription.keyVaultService.managedHsms":                         tagFilteredList((*mqlAzureSubscriptionKeyVaultService).GetManagedHsms),
	"azure.subscription.keyVaultService.vaults":                              tagFilteredList((*mqlAzureSubscriptionKeyVaultService).GetVaults),
	"azure.subscription.kustoService.clusters":                               tagFilteredList((*mqlAzureSubscriptionKustoService).GetClusters),
	"azure.subscription.logicService.workflows":                              tagFilteredList((*mqlAzureSubscriptionLogicService).GetWorkflows),
	"azure.subscription.machineLearningService.registries":                   tagFilteredList((*mqlAzureSubscriptionMachineLearningService).GetRegistries),
	"azure.subscription.machineLearningService.workspaces":                   tagFilteredList((*mqlAzureSubscriptionMachineLearningService).GetWorkspaces),
	"azure.subscription.monitorService.actionGroups":                         tagFilteredList((*mqlAzureSubscriptionMonitorService).GetActionGroups),
	"azure.subscription.monitorService.applicationInsights":                  tagFilteredList((*mqlAzureSubscriptionMonitorService).GetApplicationInsights),
	"azure.subscription.monitorService.logProfiles":                          tagFilteredList((*mqlAzureSubscriptionMonitorService).GetLogProfiles),
	"azure.subscription.monitorService.metricAlerts":                         tagFilteredList((*mqlAzureSubscriptionMonitorService).GetMetricAlerts),
	"azure.subscription.monitorService.privateLinkScopes":                    tagFilteredList((*mqlAzureSubscriptionMonitorService).GetPrivateLinkScopes),
	"azure.subscription.monitorService.queryPacks":                           tagFilteredList((*mqlAzureSubscriptionMonitorService).GetQueryPacks),
	"azure.subscription.monitorService.scheduledQueryRules":                  tagFilteredList((*mqlAzureSubscriptionMonitorService).GetScheduledQueryRules),
	"azure.subscription.monitorService.workspaces":                           tagFilteredList((*mqlAzureSubscriptionMonitorService).GetWorkspaces),
	"azure.subscription.mySqlService.flexibleServers":                        tagFilteredList((*mqlAzureSubscriptionMySqlService).GetFlexibleServers),
	"azure.subscription.mySqlService.servers":                                tagFilteredList((*mqlAzureSubscriptionMySqlService).GetServers),
	"azure.subscription.netAppService.accounts":                              tagFilteredList((*mqlAzureSubscriptionNetAppService).GetAccounts),
	"azure.subscription.networkService.applicationFirewallPolicies":          tagFilteredList((*mqlAzureSubscriptionNetworkService).GetApplicationFirewallPolicies),
	"azure.subscription.networkService.applicationGateways":                  tagFilteredList((*mqlAzureSubscriptionNetworkService).GetApplicationGateways),
	"azure.subscription.networkService.applicationSecurityGroups":            tagFilteredList((*mqlAzureSubscriptionNetworkService).GetApplicationSecurityGroups),
	"azure.subscription.networkService.bastionHosts":                         tagFilteredList((*mqlAzureSubscriptionNetworkService).GetBastionHosts),
	"azure.subscription.networkService.customIpPrefixes":                     tagFilteredList((*mqlAzureSubscriptionNetworkService).GetCustomIpPrefixes),
	"azure.subscription.networkService.ddosCustomPolicies":                   tagFilteredList((*mqlAzureSubscriptionNetworkService).GetDdosCustomPolicies),
	"azure.subscription.networkService.ddosProtectionPlans":                  tagFilteredList((*mqlAzureSubscriptionNetworkService).GetDdosProtectionPlans),
	"azure.subscription.networkService.expressRouteCircuits":                 tagFilteredList((*mqlAzureSubscriptionNetworkService).GetExpressRouteCircuits),
	"azure.subscription.networkService.expressRouteGateways":                 tagFilteredList((*mqlAzureSubscriptionNetworkService).GetExpressRouteGateways),
	"azure.subscription.networkService.expressRouteLags":                     tagFilteredList((*mqlAzureSubscriptionNetworkService).GetExpressRouteLags),
	"azure.subscription.networkService.expressRoutePorts":                    tagFilteredList((*mqlAzureSubscriptionNetworkService).GetExpressRoutePorts),
	"azure.subscription.networkService.firewallPolicies":                     tagFilteredList((*mqlAzureSubscriptionNetworkService).GetFirewallPolicies),
	"azure.subscription.networkService.firewalls":                            tagFilteredList((*mqlAzureSubscriptionNetworkService).GetFirewalls),
	"azure.subscription.networkService.interfaces":                           tagFilteredList((*mqlAzureSubscriptionNetworkService).GetInterfaces),
	"azure.subscription.networkService.ipAllocations":                        tagFilteredList((*mqlAzureSubscriptionNetworkService).GetIpAllocations),
	"azure.subscription.networkService.ipGroups":                             tagFilteredList((*mqlAzureSubscriptionNetworkService).GetIpGroups),
	"azure.subscription.networkService.loadBalancers":                        tagFilteredList((*mqlAzureSubscriptionNetworkService).GetLoadBalancers),
	"azure.subscription.networkService.localNetworkGateways":                 tagFilteredList((*mqlAzureSubscriptionNetworkService).GetLocalNetworkGateways),
	"azure.subscription.networkService.natGateways":                          tagFilteredList((*mqlAzureSubscriptionNetworkService).GetNatGateways),
	"azure.subscription.networkService.networkManagers":                      tagFilteredList((*mqlAzureSubscriptionNetworkService).GetNetworkManagers),
	"azure.subscription.networkService.privateEndpoints":                     tagFilteredList((*mqlAzureSubscriptionNetworkService).GetPrivateEndpoints),
	"azure.subscription.networkService.privateLinkServices":                  tagFilteredList((*mqlAzureSubscriptionNetworkService).GetPrivateLinkServices),
	"azure.subscription.networkService.publicIpAddresses":                    tagFilteredList((*mqlAzureSubscriptionNetworkService).GetPublicIpAddresses),
	"azure.subscription.networkService.publicIpPrefixes":                     tagFilteredList((*mqlAzureSubscriptionNetworkService).GetPublicIpPrefixes),
	"azure.subscription.networkService.routeFilters":                         tagFilteredList((*mqlAzureSubscriptionNetworkService).GetRouteFilters),
	"azure.subscription.networkService.routeTables":                          tagFilteredList((*mqlAzureSubscriptionNetworkService).GetRouteTables),
	"azure.subscription.networkService.securityGroups":                       tagFilteredList((*mqlAzureSubscriptionNetworkService).GetSecurityGroups),
	"azure.subscription.networkService.securityPerimeters":                   tagFilteredList((*mqlAzureSubscriptionNetworkService).GetSecurityPerimeters),
	"azure.subscription.networkService.serviceEndpointPolicies":              tagFilteredList((*mqlAzureSubscriptionNetworkService).GetServiceEndpointPolicies),
	"azure.subscription.networkService.trafficManagerProfiles":               tagFilteredList((*mqlAzureSubscriptionNetworkService).GetTrafficManagerProfiles),
	"azure.subscription.networkService.virtualAppliances":                    tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualAppliances),
	"azure.subscription.networkService.virtualHubs":                          tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualHubs),
	"azure.subscription.networkService.virtualNetworkAppliances":             tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualNetworkAppliances),
	"azure.subscription.networkService.virtualNetworkGateways":               tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualNetworkGateways),
	"azure.subscription.networkService.virtualNetworks":                      tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualNetworks),
	"azure.subscription.networkService.virtualNetworkTaps":                   tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualNetworkTaps),
	"azure.subscription.networkService.virtualRouters":                       tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualRouters),
	"azure.subscription.networkService.virtualWans":                          tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVirtualWans),
	"azure.subscription.networkService.vpnGateways":                          tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVpnGateways),
	"azure.subscription.networkService.vpnServerConfigurations":              tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVpnServerConfigurations),
	"azure.subscription.networkService.vpnSites":                             tagFilteredList((*mqlAzureSubscriptionNetworkService).GetVpnSites),
	"azure.subscription.networkService.watchers":                             tagFilteredList((*mqlAzureSubscriptionNetworkService).GetWatchers),
	"azure.subscription.postgreSqlService.flexibleServers":                   tagFilteredList((*mqlAzureSubscriptionPostgreSqlService).GetFlexibleServers),
	"azure.subscription.postgreSqlService.servers":                           tagFilteredList((*mqlAzureSubscriptionPostgreSqlService).GetServers),
	"azure.subscription.purviewService.accounts":                             tagFilteredList((*mqlAzureSubscriptionPurviewService).GetAccounts),
	"azure.subscription.recoveryServicesService.vaults":                      tagFilteredList((*mqlAzureSubscriptionRecoveryServicesService).GetVaults),
	"azure.subscription.resourceGroups":                                      tagFilteredList((*mqlAzureSubscription).GetResourceGroups),
	"azure.subscription.resources":                                           tagFilteredList((*mqlAzureSubscription).GetResources),
	"azure.subscription.searchService.services":                              tagFilteredList((*mqlAzureSubscriptionSearchService).GetServices),
	"azure.subscription.serviceBusService.namespaces":                        tagFilteredList((*mqlAzureSubscriptionServiceBusService).GetNamespaces),
	"azure.subscription.serviceFabricService.clusters":                       tagFilteredList((*mqlAzureSubscriptionServiceFabricService).GetClusters),
	"azure.subscription.signalRService.instances":                            tagFilteredList((*mqlAzureSubscriptionSignalRService).GetInstances),
	"azure.subscription.sqlService.managedInstances":                         tagFilteredList((*mqlAzureSubscriptionSqlService).GetManagedInstances),
	"azure.subscription.sqlService.servers":                                  tagFilteredList((*mqlAzureSubscriptionSqlService).GetServers),
	"azure.subscription.sqlVirtualMachineService.groups":                     tagFilteredList((*mqlAzureSubscriptionSqlVirtualMachineService).GetGroups),
	"azure.subscription.sqlVirtualMachineService.virtualMachines":            tagFilteredList((*mqlAzureSubscriptionSqlVirtualMachineService).GetVirtualMachines),
	"azure.subscription.sreAgentService.agents":                              tagFilteredList((*mqlAzureSubscriptionSreAgentService).GetAgents),
	"azure.subscription.storageCacheService.amlFilesystems":                  tagFilteredList((*mqlAzureSubscriptionStorageCacheService).GetAmlFilesystems),
	"azure.subscription.storageService.accounts":                             tagFilteredList((*mqlAzureSubscriptionStorageService).GetAccounts),
	"azure.subscription.synapseService.workspaces":                           tagFilteredList((*mqlAzureSubscriptionSynapseService).GetWorkspaces),
	"azure.subscription.videoIndexerService.accounts":                        tagFilteredList((*mqlAzureSubscriptionVideoIndexerService).GetAccounts),
	"azure.subscription.webPubSubService.instances":                          tagFilteredList((*mqlAzureSubscriptionWebPubSubService).GetInstances),
	"azure.subscription.webService.aiGateways":                               tagFilteredList((*mqlAzureSubscriptionWebService).GetAiGateways),
	"azure.subscription.webService.apps":                                     tagFilteredList((*mqlAzureSubscriptionWebService).GetApps),
	"azure.subscription.webService.appServicePlans":                          tagFilteredList((*mqlAzureSubscriptionWebService).GetAppServicePlans),
	"azure.subscription.webService.certificates":                             tagFilteredList((*mqlAzureSubscriptionWebService).GetCertificates),
	"azure.subscription.webService.hostingEnvironments":                      tagFilteredList((*mqlAzureSubscriptionWebService).GetHostingEnvironments),
	"azure.subscription.webService.staticSites":                              tagFilteredList((*mqlAzureSubscriptionWebService).GetStaticSites),
}

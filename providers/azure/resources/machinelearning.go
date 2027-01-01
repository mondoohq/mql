// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	ml "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/machinelearning/armmachinelearning/v5"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

type mqlAzureSubscriptionMachineLearningServiceWorkspaceInternal struct {
	cacheEncryptionKeyUri              string
	cacheEncryption                    *ml.EncryptionProperty
	cacheSystemData                    any
	cacheOutboundRules                 map[string]ml.OutboundRuleClassification
	cacheServerlessComputeSubnetId     *string
	cachePrimaryUserAssignedIdentityId *string
	cachePrivateEndpointConnections    []*ml.PrivateEndpointConnection
	cacheSharedPrivateLinks            []*ml.SharedPrivateLinkResource
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) privateLinkConnections() ([]any, error) {
	return azurePrivateEndpointConnectionsToMql(a.MqlRuntime, a.cachePrivateEndpointConnections)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) sharedPrivateLinks() ([]any, error) {
	return mlSharedPrivateLinksToMql(a.MqlRuntime, a.Id.Data, a.cacheSharedPrivateLinks)
}

// mlSharedPrivateLinksToMql builds the shared private link resources of a
// workspace. The API returns them by name only, so the cache key is the
// workspace id plus the link name; an entry without a name is skipped.
func mlSharedPrivateLinksToMql(runtime *plugin.Runtime, workspaceId string, links []*ml.SharedPrivateLinkResource) ([]any, error) {
	res := make([]any, 0, len(links))
	for _, l := range links {
		if l == nil || l.Name == nil || *l.Name == "" {
			continue
		}
		p := orZero(l.Properties)
		r, err := CreateResource(runtime, ResourceAzureSubscriptionMachineLearningServiceWorkspaceSharedPrivateLink, map[string]*llx.RawData{
			"__id":                  llx.StringData(subResourceCacheID(nil, workspaceId, "sharedPrivateLinks", *l.Name)),
			"name":                  llx.StringDataPtr(l.Name),
			"groupId":               llx.StringDataPtr(p.GroupID),
			"privateLinkResourceId": llx.StringDataPtr(p.PrivateLinkResourceID),
			"status":                llx.StringDataPtr(stringEnumPtr(p.Status)),
			"requestMessage":        llx.StringDataPtr(p.RequestMessage),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// serverlessComputeSubnet resolves the subnet serverless jobs attach to. Null
// when serverless compute uses the Microsoft-managed network.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) serverlessComputeSubnet() (*mqlAzureSubscriptionNetworkServiceSubnet, error) {
	return resolveDelegatedSubnet(a.MqlRuntime, a.cacheServerlessComputeSubnetId, &a.ServerlessComputeSubnet)
}

// primaryUserAssignedIdentity resolves the identity the workspace acts through
// for managed resources. Null when it acts through its system-assigned
// identity.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) primaryUserAssignedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	if a.cachePrimaryUserAssignedIdentityId == nil || *a.cachePrimaryUserAssignedIdentityId == "" {
		a.PrimaryUserAssignedIdentity.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// "__id", not "id": azure.subscription.managedIdentity declares no id field,
	// so SetAllData rejected the arg and this accessor returned an error for
	// every workspace that has a primary user-assigned identity. The other
	// twelve callers all key it this way.
	res, err := NewResource(a.MqlRuntime, "azure.subscription.managedIdentity",
		map[string]*llx.RawData{"__id": llx.StringDataPtr(a.cachePrimaryUserAssignedIdentityId)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionManagedIdentity), nil
}

func initAzureSubscriptionMachineLearningService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}

	conn, ok := runtime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	args["subscriptionId"] = llx.StringData(conn.SubId())

	return args, nil, nil
}

func (a *mqlAzureSubscriptionMachineLearningService) id() (string, error) {
	return "azure.subscription.machineLearningService/" + a.SubscriptionId.Data, nil
}

// initAzureSubscriptionMachineLearningServiceWorkspace resolves a single
// workspace by its ARM id. Called without arguments, as for a discovered
// azure-machinelearning-workspace asset, it takes the id from the asset.
func initAzureSubscriptionMachineLearningServiceWorkspace(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromServiceList(runtime, args,
		ResourceAzureSubscriptionMachineLearningService,
		func(s *mqlAzureSubscriptionMachineLearningService) *plugin.TValue[[]any] { return s.GetWorkspaces() },
		ResourceAzureSubscriptionMachineLearningServiceWorkspace)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) id() (string, error) {
	return a.Id.Data, nil
}

// managedNetworkOutboundRules maps the workspace's managed-network approved
// outbound rules (a name-keyed, type-discriminated map) to the unified rule
// resource. Rules are emitted in name order for stable output.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) managedNetworkOutboundRules() ([]any, error) {
	names := make([]string, 0, len(a.cacheOutboundRules))
	for name := range a.cacheOutboundRules {
		names = append(names, name)
	}
	sort.Strings(names)

	res := []any{}
	for _, name := range names {
		rule := a.cacheOutboundRules[name]
		if rule == nil {
			continue
		}
		var ruleType, category, status string
		var errorInformation *string
		parentRuleNames := []any{}
		if base := rule.GetOutboundRule(); base != nil {
			errorInformation = base.ErrorInformation
			parentRuleNames = strPtrsToAny(base.ParentRuleNames)
			if base.Type != nil {
				ruleType = string(*base.Type)
			}
			if base.Category != nil {
				category = string(*base.Category)
			}
			if base.Status != nil {
				status = string(*base.Status)
			}
		}
		args := map[string]*llx.RawData{
			"__id":                             llx.StringData(a.Id.Data + "/outboundRules/" + name),
			"name":                             llx.StringData(name),
			"type":                             llx.StringData(ruleType),
			"category":                         llx.StringData(category),
			"status":                           llx.StringData(status),
			"errorInformation":                 llx.StringDataPtr(errorInformation),
			"parentRuleNames":                  llx.ArrayData(parentRuleNames, types.String),
			"privateEndpointFqdns":             llx.ArrayData([]any{}, types.String),
			"destinationFqdn":                  llx.StringData(""),
			"privateEndpointResourceId":        llx.StringData(""),
			"privateEndpointSubresourceTarget": llx.StringData(""),
			"privateEndpointSparkEnabled":      llx.BoolDataPtr(nil),
			"serviceTag":                       llx.StringData(""),
			"serviceTagProtocol":               llx.StringData(""),
			"serviceTagPortRanges":             llx.StringData(""),
		}
		switch r := rule.(type) {
		case *ml.FqdnOutboundRule:
			args["destinationFqdn"] = llx.StringDataPtr(r.Destination)
		case *ml.PrivateEndpointOutboundRule:
			args["privateEndpointFqdns"] = llx.ArrayData(strPtrsToAny(r.Fqdns), types.String)
			if d := r.Destination; d != nil {
				args["privateEndpointResourceId"] = llx.StringDataPtr(d.ServiceResourceID)
				args["privateEndpointSubresourceTarget"] = llx.StringDataPtr(d.SubresourceTarget)
				args["privateEndpointSparkEnabled"] = llx.BoolDataPtr(d.SparkEnabled)
			}
		case *ml.ServiceTagOutboundRule:
			if d := r.Destination; d != nil {
				args["serviceTag"] = llx.StringDataPtr(d.ServiceTag)
				args["serviceTagProtocol"] = llx.StringDataPtr(d.Protocol)
				args["serviceTagPortRanges"] = llx.StringDataPtr(d.PortRanges)
			}
		}
		mqlRule, err := CreateResource(a.MqlRuntime, "azure.subscription.machineLearningService.workspace.managedNetworkOutboundRule", args)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRule)
	}
	return res, nil
}

func (a *mqlAzureSubscriptionMachineLearningService) workspaces() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}

	ctx := context.Background()
	client, err := ml.NewWorkspacesClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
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
			if isAzureAccessDenied(err) {
				return refusedCollection(&a.Workspaces, err, "Microsoft.MachineLearningServices/workspaces/read")
			}
			return nil, err
		}
		for _, ws := range page.Value {
			if ws == nil {
				continue
			}
			mqlWs, err := machineLearningWorkspaceToMql(a.MqlRuntime, ws)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlWs)
		}
	}
	return res, nil
}

func machineLearningWorkspaceToMql(runtime *plugin.Runtime, ws *ml.Workspace) (*mqlAzureSubscriptionMachineLearningServiceWorkspace, error) {
	sku, err := convert.JsonToDict(ws.SKU)
	if err != nil {
		return nil, err
	}
	wsSku := orZero(ws.SKU)
	identity, err := convert.JsonToDict(ws.Identity)
	if err != nil {
		return nil, err
	}

	props := ws.Properties
	if props == nil {
		props = &ml.WorkspaceProperties{}
	}

	var publicNetworkAccess *string
	var provisioningState, managedNetworkIsolationMode string
	if props.PublicNetworkAccess != nil {
		publicNetworkAccess = enumStringPtr(props.PublicNetworkAccess)
	}
	if props.ProvisioningState != nil {
		provisioningState = string(*props.ProvisioningState)
	}
	var outboundRules map[string]ml.OutboundRuleClassification
	var managedNetworkStatus *string
	var managedNetworkSparkReady *bool
	if props.ManagedNetwork != nil {
		if props.ManagedNetwork.IsolationMode != nil {
			managedNetworkIsolationMode = string(*props.ManagedNetwork.IsolationMode)
		}
		outboundRules = props.ManagedNetwork.OutboundRules
		if st := props.ManagedNetwork.Status; st != nil {
			managedNetworkStatus = stringEnumPtr(st.Status)
			managedNetworkSparkReady = st.SparkReady
		}
	}

	var encryptionStatus, encryptionKeyUri string
	if props.Encryption != nil {
		if props.Encryption.Status != nil {
			encryptionStatus = string(*props.Encryption.Status)
		}
		if props.Encryption.KeyVaultProperties != nil {
			encryptionKeyUri = convert.ToValue(props.Encryption.KeyVaultProperties.KeyIdentifier)
		}
	}

	peConns, err := convert.JsonToDictSlice(props.PrivateEndpointConnections)
	if err != nil {
		return nil, err
	}

	// Serverless compute settings are absent on a workspace that has none, in
	// which case both values stay null rather than reading as "no public IP
	// restriction configured".
	var serverlessComputeNoPublicIp *bool
	var serverlessComputeSubnetId *string
	if scs := props.ServerlessComputeSettings; scs != nil {
		serverlessComputeNoPublicIp = scs.ServerlessComputeNoPublicIP
		serverlessComputeSubnetId = scs.ServerlessComputeCustomSubnet
	}

	managedNetwork := orZero(props.ManagedNetwork)
	args := map[string]*llx.RawData{
		"managedNetworkKind":                    llx.StringDataPtr(stringEnumPtr(managedNetwork.ManagedNetworkKind)),
		"managedNetworkMonitorEnabled":          llx.BoolDataPtr(managedNetwork.EnableNetworkMonitor),
		"managedNetworkFirewallSku":             llx.StringDataPtr(stringEnumPtr(managedNetwork.FirewallSKU)),
		"managedNetworkFirewallPublicIpAddress": llx.StringDataPtr(managedNetwork.FirewallPublicIPAddress),
		"serviceSideCmkEncryptionEnabled":       llx.BoolDataPtr(props.EnableServiceSideCMKEncryption),
		"notebookPrivateLinkEnabled":            llx.BoolDataPtr(orZero(props.NotebookInfo).IsPrivateLinkEnabled),
		"id":                                    llx.StringDataPtr(ws.ID),
		"name":                                  llx.StringDataPtr(ws.Name),
		"location":                              llx.StringDataPtr(ws.Location),
		"tags":                                  llx.MapData(convert.PtrMapStrToInterface(ws.Tags), types.String),
		"kind":                                  llx.StringDataPtr(ws.Kind),
		"sku":                                   llx.DictData(sku),
		"identity":                              llx.DictData(identity),
		"workspaceId":                           llx.StringDataPtr(props.WorkspaceID),
		"friendlyName":                          llx.StringDataPtr(props.FriendlyName),
		"description":                           llx.StringDataPtr(props.Description),
		"provisioningState":                     llx.StringData(provisioningState),
		"publicNetworkAccess":                   llx.StringDataPtr(publicNetworkAccess),
		"managedNetworkIsolationMode":           llx.StringData(managedNetworkIsolationMode),
		"managedNetworkStatus":                  llx.StringDataPtr(managedNetworkStatus),
		"managedNetworkSparkReady":              llx.BoolDataPtr(managedNetworkSparkReady),
		"hbiWorkspace":                          llx.BoolDataPtr(props.HbiWorkspace),
		"allowPublicAccessWhenBehindVnet":       llx.BoolDataPtr(props.AllowPublicAccessWhenBehindVnet),
		"v1LegacyMode":                          llx.BoolDataPtr(props.V1LegacyMode),
		"discoveryUrl":                          llx.StringDataPtr(props.DiscoveryURL),
		"mlFlowTrackingUri":                     llx.StringDataPtr(props.MlFlowTrackingURI),
		"imageBuildCompute":                     llx.StringDataPtr(props.ImageBuildCompute),
		"encryptionStatus":                      llx.StringData(encryptionStatus),
		"privateEndpointConnections":            llx.ArrayData(peConns, types.Dict),
		"keyVaultId":                            llx.StringDataPtr(props.KeyVault),
		"storageAccountId":                      llx.StringDataPtr(props.StorageAccount),
		"applicationInsightsId":                 llx.StringDataPtr(props.ApplicationInsights),
		"containerRegistryId":                   llx.StringDataPtr(props.ContainerRegistry),

		"enableDataIsolation": llx.BoolDataPtr(props.EnableDataIsolation),
		"hubResourceId":       llx.StringDataPtr(props.HubResourceID),
		"associatedWorkspaces": llx.ArrayData(
			strPtrsToAny(props.AssociatedWorkspaces), types.String),
		"privateLinkCount":            llx.IntDataPtr(props.PrivateLinkCount),
		"storageHnsEnabled":           llx.BoolDataPtr(props.StorageHnsEnabled),
		"workspaceTenantId":           llx.StringDataPtr(props.TenantID),
		"serverlessComputeNoPublicIp": llx.BoolDataPtr(serverlessComputeNoPublicIp),
	}
	if err := setSkuData(runtime, args, skuName(wsSku.Name), skuTier(wsSku.Tier), skuSize(wsSku.Size), skuFamily(wsSku.Family), skuCapacity(wsSku.Capacity)); err != nil {
		return nil, err
	}
	wsIdentity := orZero(ws.Identity)
	if err := setResourceIdentity(runtime, args, sortedUserAssignedIdentityIDs(wsIdentity.UserAssignedIdentities),
		identityType(wsIdentity.Type), identityPrincipalId(wsIdentity.PrincipalID), identityTenantId(wsIdentity.TenantID)); err != nil {
		return nil, err
	}
	resource, err := CreateResource(runtime, ResourceAzureSubscriptionMachineLearningServiceWorkspace, args)
	if err != nil {
		return nil, err
	}

	mqlWs := resource.(*mqlAzureSubscriptionMachineLearningServiceWorkspace)
	mqlWs.cacheEncryptionKeyUri = encryptionKeyUri
	mqlWs.cacheOutboundRules = outboundRules
	mqlWs.cacheEncryption = orZero(props.Encryption)
	mqlWs.cacheServerlessComputeSubnetId = serverlessComputeSubnetId
	mqlWs.cachePrimaryUserAssignedIdentityId = props.PrimaryUserAssignedIdentity
	mqlWs.cachePrivateEndpointConnections = props.PrivateEndpointConnections
	mqlWs.cacheSharedPrivateLinks = props.SharedPrivateLinkResources
	sysData, err := convert.JsonToDict(ws.SystemData)
	if err != nil {
		return nil, err
	}
	mqlWs.cacheSystemData = sysData
	return mqlWs, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) encryptionKey() (*mqlAzureSubscriptionKeyVaultServiceKey, error) {
	if a.cacheEncryptionKeyUri == "" {
		a.EncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newKeyVaultKeyResource(a.MqlRuntime, a.cacheEncryptionKeyUri)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) encryptionCosmosDbAccount() (*mqlAzureSubscriptionCosmosDbServiceAccount, error) {
	id := convert.ToValue(orZero(a.cacheEncryption).CosmosDbResourceID)
	if id == "" {
		a.EncryptionCosmosDbAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionCosmosDbServiceAccount,
		map[string]*llx.RawData{"id": llx.StringData(id)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionCosmosDbServiceAccount), nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) encryptionSearchService() (*mqlAzureSubscriptionSearchServiceService, error) {
	id := convert.ToValue(orZero(a.cacheEncryption).SearchAccountResourceID)
	if id == "" {
		a.EncryptionSearchService.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	_, res, err := initFromServiceList(a.MqlRuntime, map[string]*llx.RawData{"id": llx.StringData(id)},
		ResourceAzureSubscriptionSearchService,
		(*mqlAzureSubscriptionSearchService).GetServices,
		ResourceAzureSubscriptionSearchServiceService)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionSearchServiceService), nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) encryptionStorageAccount() (*mqlAzureSubscriptionStorageServiceAccount, error) {
	id := convert.ToValue(orZero(a.cacheEncryption).StorageAccountResourceID)
	if id == "" {
		a.EncryptionStorageAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return getStorageAccount(id, a.MqlRuntime, conn)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) keyVault() (*mqlAzureSubscriptionKeyVaultServiceVault, error) {
	if a.KeyVaultId.Data == "" {
		a.KeyVault.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionKeyVaultServiceVault,
		map[string]*llx.RawData{"id": llx.StringData(a.KeyVaultId.Data)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionKeyVaultServiceVault), nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) storageAccount() (*mqlAzureSubscriptionStorageServiceAccount, error) {
	if a.StorageAccountId.Data == "" {
		a.StorageAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	return getStorageAccount(a.StorageAccountId.Data, a.MqlRuntime, conn)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) applicationInsights() (*mqlAzureSubscriptionMonitorServiceApplicationInsight, error) {
	if a.ApplicationInsightsId.Data == "" {
		a.ApplicationInsights.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionMonitorServiceApplicationInsight,
		map[string]*llx.RawData{"id": llx.StringData(a.ApplicationInsightsId.Data)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionMonitorServiceApplicationInsight), nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) containerRegistry() (*mqlAzureSubscriptionContainerRegistryServiceRegistry, error) {
	if a.ContainerRegistryId.Data == "" {
		a.ContainerRegistry.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionContainerRegistryServiceRegistry,
		map[string]*llx.RawData{"id": llx.StringData(a.ContainerRegistryId.Data)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionContainerRegistryServiceRegistry), nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpoint) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpointDeployment) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceServerlessEndpoint) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceModel) id() (string, error) {
	return a.Id.Data, nil
}

func intMapToMql(m map[string]*int32) map[string]any {
	res := map[string]any{}
	for k, v := range m {
		if v != nil {
			res[k] = int64(*v)
		}
	}
	return res
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) onlineEndpoints() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	workspaceName := parsed.Path["workspaces"]

	ctx := context.Background()
	client, err := ml.NewOnlineEndpointsClient(parsed.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(parsed.ResourceGroup, workspaceName, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureAccessDenied(err) {
				return refusedCollection(&a.OnlineEndpoints, err, "Microsoft.MachineLearningServices/workspaces/onlineEndpoints/read")
			}
			return nil, err
		}
		for _, ep := range page.Value {
			if ep == nil {
				continue
			}
			identity, err := convert.JsonToDict(ep.Identity)
			if err != nil {
				return nil, err
			}
			var publicNetworkAccess *string
			var authMode, scoringUri, swaggerUri, computeId, description, provisioningState string
			traffic := map[string]any{}
			mirrorTraffic := map[string]any{}
			if p := ep.Properties; p != nil {
				if p.AuthMode != nil {
					authMode = string(*p.AuthMode)
				}
				if p.PublicNetworkAccess != nil {
					publicNetworkAccess = enumStringPtr(p.PublicNetworkAccess)
				}
				if p.ScoringURI != nil {
					scoringUri = *p.ScoringURI
				}
				if p.SwaggerURI != nil {
					swaggerUri = *p.SwaggerURI
				}
				if p.Compute != nil {
					computeId = *p.Compute
				}
				if p.Description != nil {
					description = *p.Description
				}
				if p.ProvisioningState != nil {
					provisioningState = string(*p.ProvisioningState)
				}
				traffic = intMapToMql(p.Traffic)
				mirrorTraffic = intMapToMql(p.MirrorTraffic)
			}
			epArgs := map[string]*llx.RawData{
				"id":                  llx.StringDataPtr(ep.ID),
				"name":                llx.StringDataPtr(ep.Name),
				"location":            llx.StringDataPtr(ep.Location),
				"tags":                llx.MapData(convert.PtrMapStrToInterface(ep.Tags), types.String),
				"kind":                llx.StringDataPtr(ep.Kind),
				"identity":            llx.DictData(identity),
				"description":         llx.StringData(description),
				"authMode":            llx.StringData(authMode),
				"publicNetworkAccess": llx.StringDataPtr(publicNetworkAccess),
				"scoringUri":          llx.StringData(scoringUri),
				"swaggerUri":          llx.StringData(swaggerUri),
				"traffic":             llx.MapData(traffic, types.Int),
				"mirrorTraffic":       llx.MapData(mirrorTraffic, types.Int),
				"provisioningState":   llx.StringData(provisioningState),
			}
			epIdentity := orZero(ep.Identity)
			if err := setResourceIdentity(a.MqlRuntime, epArgs, sortedUserAssignedIdentityIDs(epIdentity.UserAssignedIdentities),
				identityType(epIdentity.Type), identityPrincipalId(epIdentity.PrincipalID), identityTenantId(epIdentity.TenantID)); err != nil {
				return nil, err
			}
			mqlRes, err := CreateResource(a.MqlRuntime, "azure.subscription.machineLearningService.workspace.onlineEndpoint", epArgs)
			if err != nil {
				return nil, err
			}
			mqlEp := mqlRes.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpoint)
			mqlEp.cacheComputeId = computeId
			sysData, err := convert.JsonToDict(ep.SystemData)
			if err != nil {
				return nil, err
			}
			mqlEp.cacheSystemData = sysData
			res = append(res, mqlEp)
		}
	}
	return res, nil
}

type mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpointInternal struct {
	cacheComputeId  string
	cacheSystemData any
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpoint) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// compute resolves the endpoint's serving compute by matching the cached ARM resource ID
// against the workspace's compute targets. Managed online endpoints have no explicit compute
// (Azure provisions it), so this returns null in that case.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpoint) compute() (*mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute, error) {
	if a.cacheComputeId == "" {
		a.Compute.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	computes, err := mlWorkspaceComputes(a.MqlRuntime, a.Id.Data)
	if err != nil {
		return nil, err
	}
	if computes.Error != nil {
		return nil, computes.Error
	}
	compute := mlComputeByID(computes.Data, a.cacheComputeId)
	if compute == nil {
		a.Compute.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return compute, nil
}

// mlWorkspaceComputes returns the compute targets of the workspace that the
// resource with the given ARM ID belongs to.
func mlWorkspaceComputes(runtime *plugin.Runtime, childId string) (*plugin.TValue[[]any], error) {
	parsed, err := ParseResourceID(childId)
	if err != nil {
		return nil, err
	}
	workspaceId := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.MachineLearningServices/workspaces/%s",
		parsed.SubscriptionID, parsed.ResourceGroup, parsed.Path["workspaces"])

	mqlWs, err := NewResource(runtime, "azure.subscription.machineLearningService.workspace",
		map[string]*llx.RawData{"id": llx.StringData(workspaceId)})
	if err != nil {
		return nil, err
	}
	return mqlWs.(*mqlAzureSubscriptionMachineLearningServiceWorkspace).GetComputes(), nil
}

// mlComputeByID returns the compute target with the given ARM ID, or nil.
func mlComputeByID(computes []any, id string) *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute {
	for _, c := range computes {
		if compute, ok := c.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute); ok && strings.EqualFold(compute.Id.Data, id) {
			return compute
		}
	}
	return nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpoint) deployments() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	workspaceName := parsed.Path["workspaces"]
	endpointName := parsed.Path["onlineendpoints"]

	ctx := context.Background()
	client, err := ml.NewOnlineDeploymentsClient(parsed.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(parsed.ResourceGroup, workspaceName, endpointName, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureAccessDenied(err) {
				return refusedCollection(&a.Deployments, err, "Microsoft.MachineLearningServices/workspaces/onlineEndpoints/deployments/read")
			}
			return nil, err
		}
		for _, dep := range page.Value {
			if dep == nil {
				continue
			}
			var skuName string
			var skuCapacity int64
			if dep.SKU != nil {
				if dep.SKU.Name != nil {
					skuName = *dep.SKU.Name
				}
				if dep.SKU.Capacity != nil {
					skuCapacity = int64(*dep.SKU.Capacity)
				}
			}
			var endpointComputeType, model, environmentId, instanceType, egressPublicNetworkAccess, description, provisioningState string
			var appInsightsEnabled bool
			var startupProbe *ml.ProbeSettings
			if dep.Properties != nil {
				if p := dep.Properties.GetOnlineDeploymentProperties(); p != nil {
					startupProbe = p.StartupProbe
					if p.EndpointComputeType != nil {
						endpointComputeType = string(*p.EndpointComputeType)
					}
					if p.Model != nil {
						model = *p.Model
					}
					if p.EnvironmentID != nil {
						environmentId = *p.EnvironmentID
					}
					if p.InstanceType != nil {
						instanceType = *p.InstanceType
					}
					if p.EgressPublicNetworkAccess != nil {
						egressPublicNetworkAccess = string(*p.EgressPublicNetworkAccess)
					}
					if p.Description != nil {
						description = *p.Description
					}
					if p.AppInsightsEnabled != nil {
						appInsightsEnabled = *p.AppInsightsEnabled
					}
					if p.ProvisioningState != nil {
						provisioningState = string(*p.ProvisioningState)
					}
				}
			}
			mqlProbe, err := mlDeploymentProbe(a.MqlRuntime, convert.ToValue(dep.ID)+"/startupProbe", startupProbe)
			if err != nil {
				return nil, err
			}
			mqlDep, err := CreateResource(a.MqlRuntime, "azure.subscription.machineLearningService.workspace.onlineEndpoint.deployment", map[string]*llx.RawData{
				"id":                        llx.StringDataPtr(dep.ID),
				"name":                      llx.StringDataPtr(dep.Name),
				"location":                  llx.StringDataPtr(dep.Location),
				"tags":                      llx.MapData(convert.PtrMapStrToInterface(dep.Tags), types.String),
				"description":               llx.StringData(description),
				"endpointComputeType":       llx.StringData(endpointComputeType),
				"model":                     llx.StringData(model),
				"environmentId":             llx.StringData(environmentId),
				"instanceType":              llx.StringData(instanceType),
				"skuName":                   llx.StringData(skuName),
				"skuCapacity":               llx.IntData(skuCapacity),
				"appInsightsEnabled":        llx.BoolData(appInsightsEnabled),
				"egressPublicNetworkAccess": llx.StringData(egressPublicNetworkAccess),
				"provisioningState":         llx.StringData(provisioningState),
				"startupProbe":              mqlProbe,
			})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(dep.SystemData)
			if err != nil {
				return nil, err
			}
			mqlDep.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpointDeployment).cacheSystemData = sysData
			res = append(res, mqlDep)
		}
	}
	return res, nil
}

// mlDeploymentProbe builds the probe resource of an online deployment, or a
// null value when the deployment does not set the probe.
func mlDeploymentProbe(runtime *plugin.Runtime, id string, p *ml.ProbeSettings) (*llx.RawData, error) {
	if p == nil {
		return llx.NilData, nil
	}
	res, err := CreateResource(runtime, ResourceAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpointDeploymentProbe, map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"initialDelay":     llx.StringDataPtr(p.InitialDelay),
		"period":           llx.StringDataPtr(p.Period),
		"timeout":          llx.StringDataPtr(p.Timeout),
		"failureThreshold": llx.IntDataPtr(p.FailureThreshold),
		"successThreshold": llx.IntDataPtr(p.SuccessThreshold),
	})
	if err != nil {
		return nil, err
	}
	return llx.ResourceData(res, ResourceAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpointDeploymentProbe), nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) serverlessEndpoints() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	workspaceName := parsed.Path["workspaces"]

	ctx := context.Background()
	client, err := ml.NewServerlessEndpointsClient(parsed.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(parsed.ResourceGroup, workspaceName, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureAccessDenied(err) {
				return refusedCollection(&a.ServerlessEndpoints, err, "Microsoft.MachineLearningServices/workspaces/serverlessEndpoints/read")
			}
			return nil, err
		}
		for _, ep := range page.Value {
			if ep == nil {
				continue
			}
			identity, err := convert.JsonToDict(ep.Identity)
			if err != nil {
				return nil, err
			}
			var authMode, endpointState, modelId, inferenceUri, marketplaceSubscriptionId, contentSafetyStatus, provisioningState string
			if p := ep.Properties; p != nil {
				if p.AuthMode != nil {
					authMode = string(*p.AuthMode)
				}
				if p.EndpointState != nil {
					endpointState = string(*p.EndpointState)
				}
				if p.ModelSettings != nil && p.ModelSettings.ModelID != nil {
					modelId = *p.ModelSettings.ModelID
				}
				if p.InferenceEndpoint != nil && p.InferenceEndpoint.URI != nil {
					inferenceUri = *p.InferenceEndpoint.URI
				}
				if p.MarketplaceSubscriptionID != nil {
					marketplaceSubscriptionId = *p.MarketplaceSubscriptionID
				}
				if p.ContentSafety != nil && p.ContentSafety.ContentSafetyStatus != nil {
					contentSafetyStatus = string(*p.ContentSafety.ContentSafetyStatus)
				}
				if p.ProvisioningState != nil {
					provisioningState = string(*p.ProvisioningState)
				}
			}
			slArgs := map[string]*llx.RawData{
				"id":                        llx.StringDataPtr(ep.ID),
				"name":                      llx.StringDataPtr(ep.Name),
				"location":                  llx.StringDataPtr(ep.Location),
				"tags":                      llx.MapData(convert.PtrMapStrToInterface(ep.Tags), types.String),
				"identity":                  llx.DictData(identity),
				"authMode":                  llx.StringData(authMode),
				"endpointState":             llx.StringData(endpointState),
				"modelId":                   llx.StringData(modelId),
				"inferenceUri":              llx.StringData(inferenceUri),
				"marketplaceSubscriptionId": llx.StringData(marketplaceSubscriptionId),
				"contentSafetyStatus":       llx.StringData(contentSafetyStatus),
				"provisioningState":         llx.StringData(provisioningState),
			}
			slIdentity := orZero(ep.Identity)
			if err := setResourceIdentity(a.MqlRuntime, slArgs, sortedUserAssignedIdentityIDs(slIdentity.UserAssignedIdentities),
				identityType(slIdentity.Type), identityPrincipalId(slIdentity.PrincipalID), identityTenantId(slIdentity.TenantID)); err != nil {
				return nil, err
			}
			mqlEp, err := CreateResource(a.MqlRuntime, "azure.subscription.machineLearningService.workspace.serverlessEndpoint", slArgs)
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(ep.SystemData)
			if err != nil {
				return nil, err
			}
			mqlServerless := mqlEp.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceServerlessEndpoint)
			mqlServerless.cacheSystemData = sysData
			res = append(res, mqlEp)
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) computes() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	workspaceName := parsed.Path["workspaces"]

	ctx := context.Background()
	client, err := ml.NewComputeClient(parsed.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(parsed.ResourceGroup, workspaceName, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureAccessDenied(err) {
				return refusedCollection(&a.Computes, err, "Microsoft.MachineLearningServices/workspaces/computes/read")
			}
			return nil, err
		}
		for _, c := range page.Value {
			if c == nil {
				continue
			}
			identity, err := convert.JsonToDict(c.Identity)
			if err != nil {
				return nil, err
			}
			var computeType, description, resourceId, computeLocation, provisioningState string
			var disableLocalAuth, isAttachedCompute bool
			var createdOn, modifiedOn *time.Time
			if c.Properties != nil {
				if p := c.Properties.GetCompute(); p != nil {
					if p.ComputeType != nil {
						computeType = string(*p.ComputeType)
					}
					if p.Description != nil {
						description = *p.Description
					}
					if p.DisableLocalAuth != nil {
						disableLocalAuth = *p.DisableLocalAuth
					}
					if p.IsAttachedCompute != nil {
						isAttachedCompute = *p.IsAttachedCompute
					}
					if p.ResourceID != nil {
						resourceId = *p.ResourceID
					}
					if p.ComputeLocation != nil {
						computeLocation = *p.ComputeLocation
					}
					if p.ProvisioningState != nil {
						provisioningState = string(*p.ProvisioningState)
					}
					createdOn = p.CreatedOn
					modifiedOn = p.ModifiedOn
				}
			}
			computeArgs := map[string]*llx.RawData{
				"id":                llx.StringDataPtr(c.ID),
				"name":              llx.StringDataPtr(c.Name),
				"location":          llx.StringDataPtr(c.Location),
				"tags":              llx.MapData(convert.PtrMapStrToInterface(c.Tags), types.String),
				"identity":          llx.DictData(identity),
				"computeType":       llx.StringData(computeType),
				"description":       llx.StringData(description),
				"disableLocalAuth":  llx.BoolData(disableLocalAuth),
				"isAttachedCompute": llx.BoolData(isAttachedCompute),
				"resourceId":        llx.StringData(resourceId),
				"computeLocation":   llx.StringData(computeLocation),
				"provisioningState": llx.StringData(provisioningState),
				"createdOn":         llx.TimeDataPtr(createdOn),
				"modifiedOn":        llx.TimeDataPtr(modifiedOn),
			}
			nodeAccess := mlComputeNodeAccessFrom(c.Properties)
			computeArgs["enableNodePublicIp"] = llx.BoolDataPtr(nodeAccess.enableNodePublicIP)
			computeArgs["sshPublicAccess"] = llx.StringDataPtr(nodeAccess.sshPublicAccess)
			computeArgs["assignedUserObjectId"] = llx.StringDataPtr(nodeAccess.assignedUserObjectID)
			computeArgs["assignedUserTenantId"] = llx.StringDataPtr(nodeAccess.assignedUserTenantID)
			computeArgs["createdByUserName"] = llx.StringDataPtr(nodeAccess.createdByUserName)
			computeArgs["createdByUserId"] = llx.StringDataPtr(nodeAccess.createdByUserID)
			computeIdentity := orZero(c.Identity)
			if err := setResourceIdentity(a.MqlRuntime, computeArgs, sortedUserAssignedIdentityIDs(computeIdentity.UserAssignedIdentities),
				identityType(computeIdentity.Type), identityPrincipalId(computeIdentity.PrincipalID), identityTenantId(computeIdentity.TenantID)); err != nil {
				return nil, err
			}
			mqlCompute, err := CreateResource(a.MqlRuntime, "azure.subscription.machineLearningService.workspace.compute", computeArgs)
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(c.SystemData)
			if err != nil {
				return nil, err
			}
			mqlComputeRes := mqlCompute.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute)
			mqlComputeRes.cacheSystemData = sysData
			mqlComputeRes.cacheSubnetId = nodeAccess.subnetID
			res = append(res, mqlCompute)
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) models() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	workspaceName := parsed.Path["workspaces"]

	ctx := context.Background()
	client, err := ml.NewModelContainersClient(parsed.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(parsed.ResourceGroup, workspaceName, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureAccessDenied(err) {
				return refusedCollection(&a.Models, err, "Microsoft.MachineLearningServices/workspaces/models/read")
			}
			return nil, err
		}
		for _, m := range page.Value {
			if m == nil {
				continue
			}
			var description, latestVersion, nextVersion, provisioningState string
			var isArchived bool
			tags := map[string]any{}
			if p := m.Properties; p != nil {
				if p.Description != nil {
					description = *p.Description
				}
				if p.LatestVersion != nil {
					latestVersion = *p.LatestVersion
				}
				if p.NextVersion != nil {
					nextVersion = *p.NextVersion
				}
				if p.IsArchived != nil {
					isArchived = *p.IsArchived
				}
				if p.ProvisioningState != nil {
					provisioningState = string(*p.ProvisioningState)
				}
				tags = convert.PtrMapStrToInterface(p.Tags)
			}
			mqlModel, err := CreateResource(a.MqlRuntime, "azure.subscription.machineLearningService.workspace.model", map[string]*llx.RawData{
				"id":                llx.StringDataPtr(m.ID),
				"name":              llx.StringDataPtr(m.Name),
				"description":       llx.StringData(description),
				"latestVersion":     llx.StringData(latestVersion),
				"nextVersion":       llx.StringData(nextVersion),
				"isArchived":        llx.BoolData(isArchived),
				"tags":              llx.MapData(tags, types.String),
				"provisioningState": llx.StringData(provisioningState),
			})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(m.SystemData)
			if err != nil {
				return nil, err
			}
			mqlModel.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceModel).cacheSystemData = sysData
			res = append(res, mqlModel)
		}
	}
	return res, nil
}

type mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpointDeploymentInternal struct {
	cacheSystemData any
}

type mqlAzureSubscriptionMachineLearningServiceWorkspaceServerlessEndpointInternal struct {
	cacheSystemData any
}

type mqlAzureSubscriptionMachineLearningServiceWorkspaceComputeInternal struct {
	cacheSystemData any
	cacheSubnetId   *string

	// instanceLock guards the compute instance settings; one detail read feeds
	// the idle shutdown, schedule, image, patching, and data mount fields.
	instanceLock    sync.Mutex
	instanceFetched bool
	instance        mlComputeInstanceSettings
}

// mlComputeNodeAccess holds the node-level network and access settings of a
// compute target, and the users tied to a compute instance. Only ComputeInstance and AmlCompute carry them; every field
// stays nil for other compute types so the MQL fields read null rather than a
// false or empty value that would claim the setting was measured.
type mlComputeNodeAccess struct {
	enableNodePublicIP   *bool
	sshPublicAccess      *string
	subnetID             *string
	assignedUserObjectID *string
	assignedUserTenantID *string
	createdByUserName    *string
	createdByUserID      *string
}

func mlComputeNodeAccessFrom(c ml.ComputeClassification) mlComputeNodeAccess {
	var out mlComputeNodeAccess
	switch v := c.(type) {
	case *ml.ComputeInstance:
		if v == nil || v.Properties == nil {
			return out
		}
		p := v.Properties
		out.enableNodePublicIP = p.EnableNodePublicIP
		if p.SSHSettings != nil && p.SSHSettings.SSHPublicAccess != nil {
			out.sshPublicAccess = new(string(*p.SSHSettings.SSHPublicAccess))
		}
		if p.Subnet != nil {
			out.subnetID = p.Subnet.ID
		}
		if s := p.PersonalComputeInstanceSettings; s != nil && s.AssignedUser != nil {
			out.assignedUserObjectID = s.AssignedUser.ObjectID
			out.assignedUserTenantID = s.AssignedUser.TenantID
		}
		if p.CreatedBy != nil {
			out.createdByUserName = p.CreatedBy.UserName
			out.createdByUserID = p.CreatedBy.UserID
		}
	case *ml.AmlCompute:
		if v == nil || v.Properties == nil {
			return out
		}
		p := v.Properties
		out.enableNodePublicIP = p.EnableNodePublicIP
		if p.RemoteLoginPortPublicAccess != nil {
			out.sshPublicAccess = new(string(*p.RemoteLoginPortPublicAccess))
		}
		if p.Subnet != nil {
			out.subnetID = p.Subnet.ID
		}
	}
	return out
}

// subnet resolves the subnet the compute nodes are placed in. Null when the
// compute is not in a customer subnet or its type has no subnet setting.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) subnet() (*mqlAzureSubscriptionNetworkServiceSubnet, error) {
	return resolveDelegatedSubnet(a.MqlRuntime, a.cacheSubnetId, &a.Subnet)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) diagnosticSettings() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	return getDiagnosticSettings(a.Id.Data, a.MqlRuntime, conn)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) roleAssignments() ([]any, error) {
	return roleAssignmentsForScope(a.MqlRuntime, a.Id.Data, &a.RoleAssignments)
}

type mqlAzureSubscriptionMachineLearningServiceWorkspaceModelInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceOnlineEndpointDeployment) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceServerlessEndpoint) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceModel) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// mlSystemDatastoresAuthMode normalizes a workspace's system datastore auth
// mode. Azure returns it in either case ("identity", "Identity"), and leaves
// it out on a workspace that never set it, which then uses the storage account
// key.
func mlSystemDatastoresAuthMode(mode *string) string {
	return strings.ToLower(orDefault(mode, "accesskey"))
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) systemDatastoresAuthMode() (string, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return "", err
	}
	subscriptionId, resourceGroup, workspaceName, err := mlWorkspaceScope(a.Id.Data)
	if err != nil {
		return "", err
	}
	client, err := ml.NewWorkspacesClient(subscriptionId, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return "", err
	}
	ws, err := client.Get(context.Background(), resourceGroup, workspaceName, nil)
	if err != nil {
		return "", classifyAzureRefusal(err, "Microsoft.MachineLearningServices/workspaces/read")
	}
	return mlSystemDatastoresAuthMode((*string)(orZero(ws.Properties).SystemDatastoresAuthMode)), nil
}

// mlComputeInstanceSettings are the settings of a compute instance that its
// detail read returns.
type mlComputeInstanceSettings struct {
	idleTimeBeforeShutdown string
	schedules              []any
	ssoEnabled             *bool
	osImage                ml.ImageMetadata
	osPatching             ml.OsPatchingStatus
	dataMounts             []*ml.ComputeInstanceDataMount
}

// mlComputeInstanceSettingsFrom extracts the compute instance settings. Absent
// values mean idle shutdown is off and no schedule is set.
func mlComputeInstanceSettingsFrom(c ml.ComputeClassification) (mlComputeInstanceSettings, error) {
	out := mlComputeInstanceSettings{schedules: []any{}}
	ci, ok := c.(*ml.ComputeInstance)
	if !ok || ci == nil || ci.Properties == nil {
		return out, nil
	}
	p := ci.Properties
	out.idleTimeBeforeShutdown = convert.ToValue(p.IdleTimeBeforeShutdown)
	out.ssoEnabled = p.EnableSSO
	out.osImage = *orZero(p.OSImageMetadata)
	out.osPatching = *orZero(out.osImage.OSPatchingStatus)
	out.dataMounts = p.DataMounts
	for _, s := range orZero(p.Schedules).ComputeStartStop {
		if s == nil {
			continue
		}
		d, err := convert.JsonToDict(s)
		if err != nil {
			return out, err
		}
		// The schedule key is a deprecated block Azure no longer uses.
		delete(d, "schedule")
		out.schedules = append(out.schedules, d)
	}
	return out, nil
}

// isComputeInstance reports whether the compute is a compute instance, the only
// type with idle shutdown and start/stop schedules. Other types read null.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) isComputeInstance() bool {
	return a.ComputeType.Data == string(ml.ComputeTypeComputeInstance)
}

// instanceSettings fetches the compute instance settings once.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) instanceSettings() (mlComputeInstanceSettings, error) {
	a.instanceLock.Lock()
	defer a.instanceLock.Unlock()
	if a.instanceFetched {
		return a.instance, nil
	}
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return mlComputeInstanceSettings{}, err
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return mlComputeInstanceSettings{}, err
	}
	client, err := ml.NewComputeClient(parsed.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return mlComputeInstanceSettings{}, err
	}
	resp, err := client.Get(context.Background(), parsed.ResourceGroup, parsed.Path["workspaces"], parsed.Path["computes"], nil)
	if err != nil {
		return mlComputeInstanceSettings{}, classifyAzureRefusal(err, "Microsoft.MachineLearningServices/workspaces/computes/read")
	}
	settings, err := mlComputeInstanceSettingsFrom(resp.Properties)
	if err != nil {
		return mlComputeInstanceSettings{}, err
	}
	a.instance = settings
	a.instanceFetched = true
	return a.instance, nil
}

// computeInstanceOnly returns the compute instance settings, or nil for any
// other compute type.
func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) computeInstanceOnly() (*mlComputeInstanceSettings, error) {
	if !a.isComputeInstance() {
		return nil, nil
	}
	s, err := a.instanceSettings()
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) ssoEnabled() (bool, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return false, err
	}
	if s == nil || s.ssoEnabled == nil {
		a.SsoEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.ssoEnabled, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osImageVersion() (string, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return "", err
	}
	if s == nil || s.osImage.CurrentImageVersion == nil {
		a.OsImageVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *s.osImage.CurrentImageVersion, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osImageLatestVersion() (string, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return "", err
	}
	if s == nil || s.osImage.LatestImageVersion == nil {
		a.OsImageLatestVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *s.osImage.LatestImageVersion, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osImageUpToDate() (bool, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return false, err
	}
	if s == nil || s.osImage.IsLatestOsImageVersion == nil {
		a.OsImageUpToDate.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.osImage.IsLatestOsImageVersion, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osRebootPending() (bool, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return false, err
	}
	if s == nil || s.osPatching.RebootPending == nil {
		a.OsRebootPending.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.osPatching.RebootPending, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osPatchStatus() (string, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return "", err
	}
	if s == nil || s.osPatching.PatchStatus == nil {
		a.OsPatchStatus.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(*s.osPatching.PatchStatus), nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osPatchedAt() (*time.Time, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return nil, err
	}
	var t *time.Time
	if s != nil {
		t = parseAzureTimestamp(s.osPatching.LatestPatchTime)
	}
	if t == nil {
		a.OsPatchedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osRebootScheduledAt() (*time.Time, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return nil, err
	}
	var t *time.Time
	if s != nil {
		t = parseAzureTimestamp(s.osPatching.ScheduledRebootTime)
	}
	if t == nil {
		a.OsRebootScheduledAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) osPatchErrors() ([]any, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return nil, err
	}
	if s == nil {
		a.OsPatchErrors.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := []any{}
	for _, e := range s.osPatching.OSPatchingErrors {
		if e != nil && e.Error != nil && e.Error.Message != nil {
			res = append(res, *e.Error.Message)
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) dataMounts() ([]any, error) {
	s, err := a.computeInstanceOnly()
	if err != nil {
		return nil, err
	}
	if s == nil {
		a.DataMounts.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return mlDataMountsToMql(a.MqlRuntime, a.Id.Data, s.dataMounts)
}

// mlDataMountsToMql builds the data mounts of a compute instance. A mount has
// no ARM id, and two mounts can share a name, so the key carries the path too.
func mlDataMountsToMql(runtime *plugin.Runtime, computeId string, mounts []*ml.ComputeInstanceDataMount) ([]any, error) {
	res := []any{}
	for _, m := range mounts {
		if m == nil {
			continue
		}
		r, err := CreateResource(runtime, ResourceAzureSubscriptionMachineLearningServiceWorkspaceComputeDataMount, map[string]*llx.RawData{
			"__id": llx.StringData(subResourceCacheID(nil, computeId, "dataMounts",
				convert.ToValue(m.MountName)+"/"+convert.ToValue(m.MountPath))),
			"name":          llx.StringDataPtr(m.MountName),
			"path":          llx.StringDataPtr(m.MountPath),
			"mode":          llx.StringDataPtr(stringEnumPtr(m.MountMode)),
			"state":         llx.StringDataPtr(stringEnumPtr(m.MountState)),
			"action":        llx.StringDataPtr(stringEnumPtr(m.MountAction)),
			"source":        llx.StringData(redactEndpoint(convert.ToValue(m.Source))),
			"sourceType":    llx.StringDataPtr(stringEnumPtr(m.SourceType)),
			"createdByName": llx.StringDataPtr(m.CreatedBy),
			"mountedAt":     llx.TimeDataPtr(m.MountedOn),
			"error":         llx.StringDataPtr(m.Error),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) idleTimeBeforeShutdown() (string, error) {
	if !a.isComputeInstance() {
		a.IdleTimeBeforeShutdown.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	s, err := a.instanceSettings()
	if err != nil {
		return "", err
	}
	return s.idleTimeBeforeShutdown, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) idleShutdownEnabled() (bool, error) {
	if !a.isComputeInstance() {
		a.IdleShutdownEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	s, err := a.instanceSettings()
	if err != nil {
		return false, err
	}
	return s.idleTimeBeforeShutdown != "", nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) idleShutdownMinutes() (int64, error) {
	if !a.isComputeInstance() {
		a.IdleShutdownMinutes.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	s, err := a.instanceSettings()
	if err != nil {
		return 0, err
	}
	if s.idleTimeBeforeShutdown == "" {
		return 0, nil
	}
	minutes, err := iso8601DurationMinutes(s.idleTimeBeforeShutdown)
	if err != nil {
		return 0, llx.MalformedData(err)
	}
	return minutes, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute) startStopSchedules() ([]any, error) {
	if !a.isComputeInstance() {
		a.StartStopSchedules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	s, err := a.instanceSettings()
	if err != nil {
		return nil, err
	}
	return s.schedules, nil
}

// iso8601DurationMinutes converts an ISO 8601 duration of weeks, days, hours,
// minutes, and seconds ("PT30M", "P1DT2H", "PT90S") to whole minutes, rounding
// seconds down. Years and months have no fixed length and are rejected.
func iso8601DurationMinutes(d string) (int64, error) {
	s := strings.ToUpper(strings.TrimSpace(d))
	if !strings.HasPrefix(s, "P") || len(s) < 3 {
		return 0, fmt.Errorf("invalid ISO 8601 duration %q", d)
	}
	s = s[1:]
	var seconds float64
	inTime := false
	num := ""
	sawUnit, sawTimeUnit := false, false
	for _, r := range s {
		switch {
		case r == 'T':
			if inTime || num != "" {
				return 0, fmt.Errorf("invalid ISO 8601 duration %q", d)
			}
			inTime = true
		case r >= '0' && r <= '9' || r == '.' || r == ',':
			if r == ',' {
				r = '.'
			}
			num += string(r)
		default:
			if num == "" {
				return 0, fmt.Errorf("invalid ISO 8601 duration %q", d)
			}
			var v float64
			if _, err := fmt.Sscanf(num, "%g", &v); err != nil {
				return 0, fmt.Errorf("invalid ISO 8601 duration %q", d)
			}
			num = ""
			var unit float64
			switch {
			case !inTime && r == 'W':
				unit = 7 * 24 * 3600
			case !inTime && r == 'D':
				unit = 24 * 3600
			case inTime && r == 'H':
				unit = 3600
			case inTime && r == 'M':
				unit = 60
			case inTime && r == 'S':
				unit = 1
			default:
				return 0, fmt.Errorf("unsupported ISO 8601 duration %q: only weeks, days, hours, minutes, and seconds have a fixed length", d)
			}
			seconds += v * unit
			sawUnit = true
			sawTimeUnit = sawTimeUnit || inTime
		}
	}
	// A "T" must be followed by at least one time component.
	if num != "" || !sawUnit || inTime && !sawTimeUnit {
		return 0, fmt.Errorf("invalid ISO 8601 duration %q", d)
	}
	return int64(seconds) / 60, nil
}

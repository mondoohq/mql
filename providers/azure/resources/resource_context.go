// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/azure/connection"

	azureres "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v4"
)

// This file places a discovered resource in its subscription: the resource
// group that holds it, and, for the resource types whose provider records no
// systemData, the creation and change times Azure Resource Manager keeps for
// every resource.

type mqlAzureSubscriptionResourcegroupInternal struct {
	resourcesLock sync.Mutex
	// cacheResources is every resource in the group, before tag filters, so
	// a typed resource the filters left out can still read its own record.
	cacheResources []any
	resourcesDone  bool
}

// resourceGroupNameOf returns the subscription ID and resource group name an
// ARM resource ID names. Both are empty when the ID names no resource group,
// such as a subscription-level resource, or does not parse.
func resourceGroupNameOf(resourceID string) (subscriptionID, resourceGroup string) {
	if strings.TrimSpace(resourceID) == "" {
		return "", ""
	}
	rid, err := ParseResourceID(resourceID)
	if err != nil || rid.ResourceGroup == "" {
		return "", ""
	}
	return rid.SubscriptionID, rid.ResourceGroup
}

// findResourceGroup picks the group with the given name from a list of
// azure.subscription.resourcegroup resources. ARM names are case-insensitive,
// and a resource ID may spell its group differently from the group's own
// record.
func findResourceGroup(groups []any, name string) *mqlAzureSubscriptionResourcegroup {
	for _, g := range groups {
		rg, ok := g.(*mqlAzureSubscriptionResourcegroup)
		if ok && strings.EqualFold(rg.Name.Data, name) {
			return rg
		}
	}
	return nil
}

// resourceGroupOf resolves the resource group that holds the resource with the
// given ARM ID, from the subscription's group list, which is read once per
// connection. A resource outside the connection's subscription, or one whose
// group is not listed, resolves to null.
func resourceGroupOf(runtime *plugin.Runtime, resourceID string, field *plugin.TValue[*mqlAzureSubscriptionResourcegroup]) (*mqlAzureSubscriptionResourcegroup, error) {
	subID, groupName := resourceGroupNameOf(resourceID)
	if groupName == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "azure.subscription", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	sub := res.(*mqlAzureSubscription)
	if !strings.EqualFold(sub.SubscriptionId.Data, subID) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	groups := sub.GetResourceGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	rg := findResourceGroup(groups.Data, groupName)
	if rg == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return rg, nil
}

// allResources lists every resource in the group, with the creation and change
// times Resource Manager records. The list is read once per group.
func (a *mqlAzureSubscriptionResourcegroup) allResources() ([]any, error) {
	a.resourcesLock.Lock()
	defer a.resourcesLock.Unlock()
	if a.resourcesDone {
		return a.cacheResources, nil
	}

	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	subID, _ := resourceGroupNameOf(a.Id.Data)
	if subID == "" {
		subID = conn.SubId()
	}
	client, err := azureres.NewClient(subID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	expand := "createdTime,changedTime,provisioningState"
	pager := client.NewListByResourceGroupPager(a.Name.Data, &azureres.ClientListByResourceGroupOptions{Expand: &expand})
	res := []any{}
	ctx := context.Background()
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, resource := range page.Value {
			if resource == nil {
				continue
			}
			mqlResource, err := genericResourceToMql(a.MqlRuntime, resource)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlResource)
		}
	}
	a.cacheResources = res
	a.resourcesDone = true
	return res, nil
}

func (a *mqlAzureSubscriptionResourcegroup) resources() ([]any, error) {
	all, err := a.allResources()
	if err != nil {
		return nil, err
	}
	return keepTagMatches(a.MqlRuntime, all), nil
}

// findResource picks the resource with the given ARM ID from a list of
// azure.subscription.resource resources, ignoring case as ARM does.
func findResource(list []any, id string) *mqlAzureSubscriptionResource {
	for _, r := range list {
		res, ok := r.(*mqlAzureSubscriptionResource)
		if ok && strings.EqualFold(res.Id.Data, id) {
			return res
		}
	}
	return nil
}

// armRecordTime reads one of the times Resource Manager records for the
// resource with the given ID, from its resource group's resource list. The
// field is null when the group or the record cannot be found, or when the
// record carries no such time.
func armRecordTime(runtime *plugin.Runtime, id string, field *plugin.TValue[*time.Time], pick func(*mqlAzureSubscriptionResource) *time.Time) (*time.Time, error) {
	var rgField plugin.TValue[*mqlAzureSubscriptionResourcegroup]
	rg, err := resourceGroupOf(runtime, id, &rgField)
	if err != nil {
		return nil, err
	}
	if rg == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	all, err := rg.allResources()
	if err != nil {
		return nil, err
	}
	rec := findResource(all, id)
	if rec == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t := pick(rec)
	if t == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}

func recordCreatedTime(r *mqlAzureSubscriptionResource) *time.Time { return r.CreatedTime.Data }
func recordChangedTime(r *mqlAzureSubscriptionResource) *time.Time { return r.ChangedTime.Data }

// --- resource group of each discovered resource type ---

func (a *mqlAzureSubscriptionComputeServiceVm) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionComputeServiceHybridMachine) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionBatchServiceAccount) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionNetworkServiceFirewall) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionNetworkServiceVirtualNetwork) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionNetworkServiceSecurityGroup) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGateway) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionStorageServiceAccount) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionStorageServiceAccountContainer) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionWebServiceAppsite) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionSqlServiceServer) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionPostgreSqlServiceFlexibleServer) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionMySqlServiceFlexibleServer) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionCosmosDbServiceAccount) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionKeyVaultServiceManagedHsm) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionKeyVaultServiceVault) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionAksServiceCluster) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionIotServiceIotHub) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionCacheServiceRedisInstance) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionDataFactoryServiceFactory) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionSynapseServiceWorkspace) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionContainerRegistryServiceRegistry) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionRecoveryServicesServiceVault) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionContainerAppServiceContainerApp) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccount) resourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.Id.Data, &a.ResourceGroup)
}

// --- creation and change times, for the types whose provider records no systemData ---

func (a *mqlAzureSubscriptionNetworkServiceSecurityGroup) createdTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.CreatedTime, recordCreatedTime)
}

func (a *mqlAzureSubscriptionNetworkServiceSecurityGroup) changedTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.ChangedTime, recordChangedTime)
}

func (a *mqlAzureSubscriptionNetworkServiceVirtualNetwork) createdTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.CreatedTime, recordCreatedTime)
}

func (a *mqlAzureSubscriptionNetworkServiceVirtualNetwork) changedTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.ChangedTime, recordChangedTime)
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGateway) createdTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.CreatedTime, recordCreatedTime)
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGateway) changedTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.ChangedTime, recordChangedTime)
}

func (a *mqlAzureSubscriptionNetworkServiceFirewall) createdTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.CreatedTime, recordCreatedTime)
}

func (a *mqlAzureSubscriptionNetworkServiceFirewall) changedTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.ChangedTime, recordChangedTime)
}

func (a *mqlAzureSubscriptionSqlServiceServer) createdTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.CreatedTime, recordCreatedTime)
}

func (a *mqlAzureSubscriptionSqlServiceServer) changedTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.ChangedTime, recordChangedTime)
}

func (a *mqlAzureSubscriptionSynapseServiceWorkspace) createdTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.CreatedTime, recordCreatedTime)
}

func (a *mqlAzureSubscriptionSynapseServiceWorkspace) changedTime() (*time.Time, error) {
	return armRecordTime(a.MqlRuntime, a.Id.Data, &a.ChangedTime, recordChangedTime)
}

// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
	"golang.org/x/sync/errgroup"

	azureres "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v4"
)

func (a *mqlAzureSubscription) resourceGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)

	ctx := context.Background()
	token := conn.Token()
	subId := a.SubscriptionId.Data

	client, err := azureres.NewResourceGroupsClient(subId, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(&azureres.ResourceGroupsClientListOptions{})
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, rg := range page.Value {
			if rg == nil {
				continue
			}
			var provisioningState *string
			if rg.Properties != nil {
				provisioningState = rg.Properties.ProvisioningState
			}
			mqlAzure, err := CreateResource(a.MqlRuntime, "azure.subscription.resourcegroup",
				map[string]*llx.RawData{
					"id":                llx.StringDataPtr(rg.ID),
					"name":              llx.StringDataPtr(rg.Name),
					"location":          llx.StringDataPtr(rg.Location),
					"tags":              llx.MapData(convert.PtrMapStrToInterface(rg.Tags), types.String),
					"type":              llx.StringDataPtr(rg.Type),
					"provisioningState": llx.StringDataPtr(provisioningState),
					"managedBy":         llx.StringDataPtr(rg.ManagedBy),
				},
			)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlAzure)
		}
	}

	return res, nil
}

func (a *mqlAzureSubscriptionResourcegroup) id() (string, error) {
	return a.Id.Data, nil
}

// roleAssignments lists the role assignments ARM reports for the resource group scope.
// See roleAssignmentsForScope for what that covers.
func (a *mqlAzureSubscriptionResourcegroup) roleAssignments() ([]any, error) {
	return roleAssignmentsForScope(a.MqlRuntime, a.Id.Data, &a.RoleAssignments)
}

// resourceGroupFanOutLimit bounds how many resource groups one lister asks at a
// time. ARM throttles per subscription, so it stays small.
const resourceGroupFanOutLimit = 10

// ARM types whose list API is scoped to one resource group.
const (
	virtualNetworkGatewayType = "Microsoft.Network/virtualNetworkGateways"
	localNetworkGatewayType   = "Microsoft.Network/localNetworkGateways"
)

// listByResourceGroup calls list once per group, at most
// resourceGroupFanOutLimit at a time, and merges the results in the order of
// groups. It fails when any group fails.
func listByResourceGroup[T any](groups []string, list func(group string) ([]T, error)) ([]T, error) {
	perGroup := make([][]T, len(groups))
	var panics syncx.Panics
	var grp errgroup.Group
	grp.SetLimit(resourceGroupFanOutLimit)
	for i, group := range groups {
		grp.Go(func() (err error) {
			panics.Catch(func() { perGroup[i], err = list(group) })
			return err
		})
	}
	err := grp.Wait()
	panics.Rethrow()
	if err != nil {
		return nil, err
	}
	var res []T
	for _, items := range perGroup {
		res = append(res, items...)
	}
	return res, nil
}

// gatewayResourceGroups returns the resource groups to ask for gateways of the
// given ARM type. The subscription's resource list names the groups that hold
// one, and it is read once for both gateway types. When it cannot answer, every
// resource group is returned.
func (a *mqlAzureSubscriptionNetworkService) gatewayResourceGroups(armType string) ([]string, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	subId := a.SubscriptionId.Data

	a.gatewayGroupsOnce.Do(func() {
		client, err := azureres.NewClient(subId, conn.Token(), &arm.ClientOptions{
			ClientOptions: conn.ClientOptions(),
		})
		if err == nil {
			a.gatewayGroups, err = resourceGroupsByType(context.Background(), client, virtualNetworkGatewayType, localNetworkGatewayType)
		}
		if err != nil {
			log.Debug().Err(err).Msg("azure> could not find the resource groups that hold gateways, asking all of them")
		}
	})
	if a.gatewayGroups != nil {
		return a.gatewayGroups[strings.ToLower(armType)], nil
	}

	// __id has to be explicit: azure.subscription.id() reads the `id` field,
	// which these args do not carry, so without it every such reference shares
	// the empty cache key and resolves to whichever subscription got there first.
	sub, err := CreateResource(a.MqlRuntime, "azure.subscription", map[string]*llx.RawData{
		"__id":           llx.StringData("/subscriptions/" + subId),
		"subscriptionId": llx.StringData(subId),
	})
	if err != nil {
		return nil, err
	}
	rgs := sub.(*mqlAzureSubscription).GetResourceGroups()
	if rgs.Error != nil {
		return nil, rgs.Error
	}
	groups := make([]string, 0, len(rgs.Data))
	for _, rg := range rgs.Data {
		groups = append(groups, rg.(*mqlAzureSubscriptionResourcegroup).Name.Data)
	}
	return groups, nil
}

// resourceGroupsByType returns the names of the resource groups that hold a
// resource of one of the given ARM types, keyed by the lowercased type.
//
// ARM answers a list the caller may not read with an empty page instead of a
// 403. An empty result therefore only counts when the caller can see any
// resource at all. Otherwise it is an error, and the caller must not conclude
// that the subscription holds none.
func resourceGroupsByType(ctx context.Context, client *azureres.Client, armTypes ...string) (map[string][]string, error) {
	clauses := make([]string, len(armTypes))
	for i, armType := range armTypes {
		clauses[i] = fmt.Sprintf("resourceType eq '%s'", armType)
	}
	filter := strings.Join(clauses, " or ")

	groups := map[string][]string{}
	seen := map[string]struct{}{}
	pager := client.NewListPager(&azureres.ClientListOptions{Filter: &filter})
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, resource := range page.Value {
			if resource == nil || resource.ID == nil || resource.Type == nil {
				continue
			}
			id, err := ParseResourceID(*resource.ID)
			if err != nil {
				return nil, err
			}
			armType := strings.ToLower(*resource.Type)
			key := armType + "\x00" + strings.ToLower(id.ResourceGroup)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			groups[armType] = append(groups[armType], id.ResourceGroup)
		}
	}
	if len(groups) > 0 {
		return groups, nil
	}

	one := int32(1)
	probe := client.NewListPager(&azureres.ClientListOptions{Top: &one})
	for probe.More() {
		page, err := probe.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		if len(page.Value) > 0 {
			return groups, nil
		}
	}
	return nil, errors.New("the resource list of the subscription is empty")
}

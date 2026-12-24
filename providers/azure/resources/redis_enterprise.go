// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/redisenterprise/armredisenterprise/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

const redisEnterpriseClusterResource = "azure.subscription.cacheService.redisEnterpriseCluster"

type mqlAzureSubscriptionCacheServiceRedisEnterpriseClusterInternal struct {
	cacheEncryptionKeyUrl           string
	cacheEncryptionKeyIdentityId    string
	cacheSystemAssignedPrincipal    string
	cacheSystemAssignedTenant       string
	cachePrivateEndpointConnections []*armredisenterprise.PrivateEndpointConnection
}

func (a *mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionCacheServiceRedisEnterpriseClusterDatabase) id() (string, error) {
	return a.Id.Data, nil
}

func initAzureSubscriptionCacheServiceRedisEnterpriseCluster(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromServiceList(runtime, args,
		ResourceAzureSubscriptionCacheService,
		func(s *mqlAzureSubscriptionCacheService) *plugin.TValue[[]any] { return s.GetRedisEnterpriseClusters() },
		ResourceAzureSubscriptionCacheServiceRedisEnterpriseCluster)
}

func (a *mqlAzureSubscriptionCacheService) redisEnterpriseClusters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()

	client, err := armredisenterprise.NewClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	res := []any{}
	pager := client.NewListPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, classifyAzureRefusal(err, "Microsoft.Cache/redisEnterprise/read")
		}
		for _, cluster := range page.Value {
			if cluster == nil {
				continue
			}
			mqlCluster, err := newRedisEnterpriseCluster(a.MqlRuntime, cluster)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlCluster)
		}
	}
	return res, nil
}

// redisEnterpriseClusterArgs maps a cluster record onto the resource's plain
// fields. A cluster returned without properties reports those fields as null.
func redisEnterpriseClusterArgs(cluster *armredisenterprise.Cluster) map[string]*llx.RawData {
	props := orZero(cluster.Properties)
	zones := []any{}
	for _, z := range cluster.Zones {
		if z != nil {
			zones = append(zones, *z)
		}
	}
	return map[string]*llx.RawData{
		"id":                        llx.StringDataPtr(cluster.ID),
		"name":                      llx.StringDataPtr(cluster.Name),
		"location":                  llx.StringDataPtr(cluster.Location),
		"type":                      llx.StringDataPtr(cluster.Type),
		"kind":                      llx.StringDataPtr(stringEnumPtr(cluster.Kind)),
		"tags":                      llx.MapData(convert.PtrMapStrToInterface(cluster.Tags), types.String),
		"zones":                     llx.ArrayData(zones, types.String),
		"hostName":                  llx.StringDataPtr(props.HostName),
		"minimumTlsVersion":         llx.StringDataPtr(stringEnumPtr(props.MinimumTLSVersion)),
		"publicNetworkAccess":       llx.StringDataPtr(stringEnumPtr(props.PublicNetworkAccess)),
		"highAvailability":          llx.StringDataPtr(stringEnumPtr(props.HighAvailability)),
		"redundancyMode":            llx.StringDataPtr(stringEnumPtr(props.RedundancyMode)),
		"redisVersion":              llx.StringDataPtr(props.RedisVersion),
		"provisioningState":         llx.StringDataPtr(stringEnumPtr(props.ProvisioningState)),
		"resourceState":             llx.StringDataPtr(stringEnumPtr(props.ResourceState)),
		"encryptionKeyIdentityType": llx.StringDataPtr(stringEnumPtr(redisEnterpriseKeyIdentity(cluster).IdentityType)),
	}
}

// redisEnterpriseCMK returns the cluster's customer-managed key settings, or
// the zero value when the cluster uses Microsoft-managed keys. Azure reports a
// Microsoft-managed cluster with no encryption block or an empty one.
func redisEnterpriseCMK(cluster *armredisenterprise.Cluster) *armredisenterprise.ClusterPropertiesEncryptionCustomerManagedKeyEncryption {
	encryption := orZero(orZero(cluster.Properties).Encryption)
	return orZero(encryption.CustomerManagedKeyEncryption)
}

// redisEnterpriseKeyIdentity returns the identity settings the cluster reaches
// its customer-managed key with, or the zero value when there are none.
func redisEnterpriseKeyIdentity(cluster *armredisenterprise.Cluster) *armredisenterprise.ClusterPropertiesEncryptionCustomerManagedKeyEncryptionKeyIdentity {
	return orZero(redisEnterpriseCMK(cluster).KeyEncryptionKeyIdentity)
}

func newRedisEnterpriseCluster(runtime *plugin.Runtime, cluster *armredisenterprise.Cluster) (*mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster, error) {
	args := redisEnterpriseClusterArgs(cluster)

	sku := orZero(cluster.SKU)
	if err := setSkuData(runtime, args, skuName(sku.Name), skuCapacity(sku.Capacity)); err != nil {
		return nil, err
	}
	identity := orZero(cluster.Identity)
	if err := setResourceIdentity(runtime, args, sortedUserAssignedIdentityIDs(identity.UserAssignedIdentities),
		identityType(identity.Type), identityPrincipalId(identity.PrincipalID), identityTenantId(identity.TenantID)); err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, redisEnterpriseClusterResource, args)
	if err != nil {
		return nil, err
	}
	mqlCluster := res.(*mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster)
	cmk := redisEnterpriseCMK(cluster)
	mqlCluster.cacheEncryptionKeyUrl = convert.ToValue(cmk.KeyEncryptionKeyURL)
	mqlCluster.cacheEncryptionKeyIdentityId = convert.ToValue(redisEnterpriseKeyIdentity(cluster).UserAssignedIdentityResourceID)
	mqlCluster.cacheSystemAssignedPrincipal = convert.ToValue(identity.PrincipalID)
	mqlCluster.cacheSystemAssignedTenant = convert.ToValue(identity.TenantID)
	mqlCluster.cachePrivateEndpointConnections = orZero(cluster.Properties).PrivateEndpointConnections
	return mqlCluster, nil
}

// privateEndpointConnections reads the list the cluster response carries. A
// response without it is null, not empty: an empty list would state that the
// cluster has no private endpoint.
func (a *mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster) privateEndpointConnections() ([]any, error) {
	if a.cachePrivateEndpointConnections == nil {
		a.PrivateEndpointConnections.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return azurePrivateEndpointConnectionsToMql(a.MqlRuntime, a.cachePrivateEndpointConnections)
}

func (a *mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster) encryptionKey() (*mqlAzureSubscriptionKeyVaultServiceKey, error) {
	if a.cacheEncryptionKeyUrl == "" {
		a.EncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newKeyVaultKeyResource(a.MqlRuntime, a.cacheEncryptionKeyUrl)
}

func (a *mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster) encryptionKeyIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	switch a.EncryptionKeyIdentityType.Data {
	case string(armredisenterprise.CmkIdentityTypeUserAssignedIdentity):
		if a.cacheEncryptionKeyIdentityId != "" {
			res, err := NewResource(a.MqlRuntime, "azure.subscription.managedIdentity",
				map[string]*llx.RawData{"__id": llx.StringData(a.cacheEncryptionKeyIdentityId)})
			if err != nil {
				return nil, err
			}
			return res.(*mqlAzureSubscriptionManagedIdentity), nil
		}
	case string(armredisenterprise.CmkIdentityTypeSystemAssignedIdentity):
		return newSystemAssignedManagedIdentity(a.MqlRuntime, a.Id.Data,
			a.cacheSystemAssignedPrincipal, a.cacheSystemAssignedTenant, &a.EncryptionKeyIdentity)
	}
	a.EncryptionKeyIdentity.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster) databases() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()

	rid, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	clusterName, err := rid.Component("redisEnterprise")
	if err != nil {
		return nil, err
	}
	if rid.ResourceGroup == "" {
		return nil, errors.New("cannot list Azure Managed Redis databases: the cluster id has no resource group")
	}

	client, err := armredisenterprise.NewDatabasesClient(rid.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	res := []any{}
	pager := client.NewListByClusterPager(rid.ResourceGroup, clusterName, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, classifyAzureRefusal(err, "Microsoft.Cache/redisEnterprise/databases/read")
		}
		for _, db := range page.Value {
			if db == nil {
				continue
			}
			mqlDb, err := CreateResource(a.MqlRuntime, "azure.subscription.cacheService.redisEnterpriseCluster.database",
				redisEnterpriseDatabaseArgs(db))
			if err != nil {
				return nil, err
			}
			res = append(res, mqlDb)
		}
	}
	return res, nil
}

// redisEnterpriseDatabaseArgs maps a database record onto the resource's
// fields. Persistence settings Azure leaves out report as null.
func redisEnterpriseDatabaseArgs(db *armredisenterprise.Database) map[string]*llx.RawData {
	props := orZero(db.Properties)
	persistence := orZero(props.Persistence)
	return map[string]*llx.RawData{
		"id":                       llx.StringDataPtr(db.ID),
		"name":                     llx.StringDataPtr(db.Name),
		"clientProtocol":           llx.StringDataPtr(stringEnumPtr(props.ClientProtocol)),
		"port":                     llx.IntDataPtr(props.Port),
		"accessKeysAuthentication": llx.StringDataPtr(stringEnumPtr(props.AccessKeysAuthentication)),
		"clusteringPolicy":         llx.StringDataPtr(stringEnumPtr(props.ClusteringPolicy)),
		"evictionPolicy":           llx.StringDataPtr(stringEnumPtr(props.EvictionPolicy)),
		"deferUpgrade":             llx.StringDataPtr(stringEnumPtr(props.DeferUpgrade)),
		"redisVersion":             llx.StringDataPtr(props.RedisVersion),
		"provisioningState":        llx.StringDataPtr(stringEnumPtr(props.ProvisioningState)),
		"resourceState":            llx.StringDataPtr(stringEnumPtr(props.ResourceState)),
		"aofEnabled":               llx.BoolDataPtr(persistence.AofEnabled),
		"aofFrequency":             llx.StringDataPtr(stringEnumPtr(persistence.AofFrequency)),
		"rdbEnabled":               llx.BoolDataPtr(persistence.RdbEnabled),
		"rdbFrequency":             llx.StringDataPtr(stringEnumPtr(persistence.RdbFrequency)),
	}
}

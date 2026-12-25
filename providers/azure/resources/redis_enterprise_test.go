// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/redisenterprise/armredisenterprise/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: shaped after the Microsoft.Cache/redisEnterprise GET response in
// the REST API reference, with a customer-managed key reached through a
// user-assigned identity; no live cluster was read.
const redisEnterpriseClusterCMKJSON = `{
  "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache1",
  "name": "cache1",
  "type": "Microsoft.Cache/redisEnterprise",
  "location": "West US",
  "kind": "v2",
  "tags": {"env": "prod"},
  "zones": ["1", "2", "3"],
  "sku": {"name": "Balanced_B5"},
  "identity": {
    "type": "UserAssigned",
    "userAssignedIdentities": {
      "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id1": {}
    }
  },
  "properties": {
    "hostName": "cache1.westus.redis.azure.net",
    "minimumTlsVersion": "1.2",
    "publicNetworkAccess": "Disabled",
    "highAvailability": "Enabled",
    "redundancyMode": "ZR",
    "redisVersion": "7",
    "provisioningState": "Succeeded",
    "resourceState": "Running",
    "encryption": {
      "customerManagedKeyEncryption": {
        "keyEncryptionKeyIdentity": {
          "identityType": "userAssignedIdentity",
          "userAssignedIdentityResourceId": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id1"
        },
        "keyEncryptionKeyUrl": "https://vault1.vault.azure.net/keys/key1/0123456789abcdef"
      }
    }
  }
}`

func decodeRedisEnterpriseCluster(t *testing.T, raw string) *armredisenterprise.Cluster {
	t.Helper()
	var c armredisenterprise.Cluster
	require.NoError(t, json.Unmarshal([]byte(raw), &c))
	return &c
}

func TestRedisEnterpriseClusterArgs(t *testing.T) {
	cluster := decodeRedisEnterpriseCluster(t, redisEnterpriseClusterCMKJSON)
	args := redisEnterpriseClusterArgs(cluster)

	assert.Equal(t, "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache1", args["id"].Value)
	assert.Equal(t, "cache1", args["name"].Value)
	assert.Equal(t, "West US", args["location"].Value)
	assert.Equal(t, "v2", args["kind"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
	assert.Equal(t, []any{"1", "2", "3"}, args["zones"].Value)
	assert.Equal(t, "cache1.westus.redis.azure.net", args["hostName"].Value)
	assert.Equal(t, "1.2", args["minimumTlsVersion"].Value)
	assert.Equal(t, "Disabled", args["publicNetworkAccess"].Value)
	assert.Equal(t, "Enabled", args["highAvailability"].Value)
	assert.Equal(t, "ZR", args["redundancyMode"].Value)
	assert.Equal(t, "7", args["redisVersion"].Value)
	assert.Equal(t, "Succeeded", args["provisioningState"].Value)
	assert.Equal(t, "Running", args["resourceState"].Value)
	assert.Equal(t, "userAssignedIdentity", args["encryptionKeyIdentityType"].Value)

	cmk := redisEnterpriseCMK(cluster)
	assert.Equal(t, "https://vault1.vault.azure.net/keys/key1/0123456789abcdef", *cmk.KeyEncryptionKeyURL)
	assert.Equal(t, "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id1",
		*redisEnterpriseKeyIdentity(cluster).UserAssignedIdentityResourceID)
}

func TestRedisEnterpriseClusterArgs_MicrosoftManagedKey(t *testing.T) {
	// Synthetic: Azure documents an empty customerManagedKeyEncryption object as
	// the way to select Microsoft-managed keys; no live cluster was read.
	cluster := decodeRedisEnterpriseCluster(t, `{
  "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache2",
  "name": "cache2",
  "location": "West US",
  "sku": {"name": "Enterprise_E10", "capacity": 2},
  "properties": {"minimumTlsVersion": "1.2", "encryption": {"customerManagedKeyEncryption": {}}}
}`)
	args := redisEnterpriseClusterArgs(cluster)

	assert.Nil(t, args["encryptionKeyIdentityType"].Value)
	assert.Nil(t, redisEnterpriseCMK(cluster).KeyEncryptionKeyURL)
	assert.Nil(t, redisEnterpriseKeyIdentity(cluster).UserAssignedIdentityResourceID)
	// a cluster created with an old API version carries no publicNetworkAccess
	assert.Nil(t, args["publicNetworkAccess"].Value)
}

func TestRedisEnterpriseClusterArgs_NoProperties(t *testing.T) {
	// Synthetic: a list row without properties must read null, not panic.
	cluster := decodeRedisEnterpriseCluster(t, `{"id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache3", "name": "cache3"}`)
	args := redisEnterpriseClusterArgs(cluster)

	assert.Equal(t, "cache3", args["name"].Value)
	assert.Nil(t, args["minimumTlsVersion"].Value)
	assert.Nil(t, args["hostName"].Value)
	assert.Nil(t, args["kind"].Value)
	assert.Nil(t, args["encryptionKeyIdentityType"].Value)
	assert.Nil(t, redisEnterpriseCMK(cluster).KeyEncryptionKeyURL)
}

func TestRedisEnterpriseDatabaseArgs(t *testing.T) {
	// Synthetic: shaped after the redisEnterprise/databases GET response in the
	// REST API reference; no live database was read.
	var db armredisenterprise.Database
	require.NoError(t, json.Unmarshal([]byte(`{
  "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache1/databases/default",
  "name": "default",
  "type": "Microsoft.Cache/redisEnterprise/databases",
  "properties": {
    "clientProtocol": "Plaintext",
    "port": 10000,
    "accessKeysAuthentication": "Disabled",
    "clusteringPolicy": "EnterpriseCluster",
    "evictionPolicy": "NoEviction",
    "deferUpgrade": "NotDeferred",
    "redisVersion": "7.4",
    "provisioningState": "Succeeded",
    "resourceState": "Running",
    "persistence": {"aofEnabled": true, "aofFrequency": "1s", "rdbEnabled": false}
  }
}`), &db))

	args := redisEnterpriseDatabaseArgs(&db)
	assert.Equal(t, "default", args["name"].Value)
	assert.Equal(t, "Plaintext", args["clientProtocol"].Value)
	assert.Equal(t, int64(10000), args["port"].Value)
	assert.Equal(t, "Disabled", args["accessKeysAuthentication"].Value)
	assert.Equal(t, "EnterpriseCluster", args["clusteringPolicy"].Value)
	assert.Equal(t, "NoEviction", args["evictionPolicy"].Value)
	assert.Equal(t, "NotDeferred", args["deferUpgrade"].Value)
	assert.Equal(t, "7.4", args["redisVersion"].Value)
	assert.Equal(t, "Running", args["resourceState"].Value)
	assert.Equal(t, true, args["aofEnabled"].Value)
	assert.Equal(t, "1s", args["aofFrequency"].Value)
	assert.Equal(t, false, args["rdbEnabled"].Value)
	// rdbFrequency absent from the response reads null, not ""
	assert.Nil(t, args["rdbFrequency"].Value)
}

func TestRedisEnterpriseDatabaseArgs_NoProperties(t *testing.T) {
	// Synthetic: a row without properties or persistence reads null throughout.
	args := redisEnterpriseDatabaseArgs(&armredisenterprise.Database{Name: new("default")})
	assert.Equal(t, "default", args["name"].Value)
	for _, k := range []string{"clientProtocol", "port", "accessKeysAuthentication", "aofEnabled", "rdbEnabled", "aofFrequency"} {
		assert.Nil(t, args[k].Value, k)
	}
}

func redisEnterpriseClusterResourceOf(t *testing.T, raw string) *mqlAzureSubscriptionCacheServiceRedisEnterpriseCluster {
	t.Helper()
	cluster, err := newRedisEnterpriseCluster(cacheIDTestRuntime(), decodeRedisEnterpriseCluster(t, raw))
	require.NoError(t, err)
	return cluster
}

func TestRedisEnterpriseClusterPrivateEndpointConnections(t *testing.T) {
	// Synthetic: the first connection is the one in Azure's RedisEnterpriseGet
	// example (API version 2026-09-01), which carries no name; the second adds
	// the pending state. No live cluster was read.
	cluster := redisEnterpriseClusterResourceOf(t, `{
  "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache1",
  "name": "cache1",
  "kind": "v1",
  "properties": {
    "privateEndpointConnections": [
      {
        "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache1/privateEndpointConnections/cachePec",
        "properties": {
          "privateEndpoint": {"id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/privateEndpoints/cachePe"},
          "privateLinkServiceConnectionState": {"status": "Approved", "description": "Please approve my connection", "actionsRequired": "None"}
        }
      },
      {
        "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache1/privateEndpointConnections/pec2",
        "name": "pec2",
        "type": "Microsoft.Cache/redisEnterprise/privateEndpointConnections",
        "properties": {
          "privateLinkServiceConnectionState": {"status": "Pending"},
          "provisioningState": "Succeeded"
        }
      }
    ]
  }
}`)
	conns := cluster.GetPrivateEndpointConnections()
	require.NoError(t, conns.Error)
	require.Len(t, conns.Data, 2)

	first := conns.Data[0].(*mqlAzureSubscriptionPrivateEndpointConnection)
	assert.Equal(t, "cachePec", first.Name.Data)
	assert.Equal(t, "Approved", first.PrivateLinkServiceConnectionState.Data.Status.Data)
	assert.Equal(t, "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/privateEndpoints/cachePe", first.cachePrivateEndpointId)
	assert.True(t, first.ProvisioningState.IsNull())

	second := conns.Data[1].(*mqlAzureSubscriptionPrivateEndpointConnection)
	assert.Equal(t, "pec2", second.Name.Data)
	assert.Equal(t, "Pending", second.PrivateLinkServiceConnectionState.Data.Status.Data)
	assert.Equal(t, "Succeeded", second.ProvisioningState.Data)
	assert.Empty(t, second.cachePrivateEndpointId)
}

func TestRedisEnterpriseClusterPrivateEndpointConnections_NoneAndUnknown(t *testing.T) {
	// Synthetic: no target showed these. An empty list is an answer; a response
	// without the list, or without properties, is not.
	const id = `"id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cache/redisEnterprise/cache1"`

	none := redisEnterpriseClusterResourceOf(t, `{`+id+`, "properties": {"privateEndpointConnections": []}}`).GetPrivateEndpointConnections()
	require.NoError(t, none.Error)
	assert.False(t, none.IsNull())
	assert.Empty(t, none.Data)

	for name, raw := range map[string]string{
		"list left out": `{` + id + `, "properties": {"hostName": "cache1.westus.redis.azure.net"}}`,
		"list is null":  `{` + id + `, "properties": {"privateEndpointConnections": null}}`,
		"no properties": `{` + id + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			unknown := redisEnterpriseClusterResourceOf(t, raw).GetPrivateEndpointConnections()
			require.NoError(t, unknown.Error)
			assert.True(t, unknown.IsNull())
		})
	}
}

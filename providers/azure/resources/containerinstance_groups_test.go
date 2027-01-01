// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	aci "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerinstance/armcontainerinstance/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestAciContainerGroupReferences(t *testing.T) {
	// Synthetic: a group from a profile with identity rules and a secret reference; no target showed this.
	var g aci.ContainerGroup
	require.NoError(t, json.Unmarshal([]byte(`{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerInstance/containerGroups/g", "name": "g", "properties": {
		"containers": [{"name": "c", "properties": {"image": "nginx", "configMap": {"keyValuePairs": {"mode": "prod"}}}}],
		"containerGroupProfile": {"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerInstance/containerGroupProfiles/p", "revision": 4},
		"isCreatedFromStandbyPool": true,
		"identityAcls": {"defaultAccess": "System", "acls": [
			{"identity": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u", "access": "All"}, {"identity": "system", "access": "User"}]},
		"secretReferences": [{"name": "db", "identity": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u", "secretReferenceUri": "https://v.vault.azure.net/secrets/db"}]
	}}`), &g))
	res, err := aciContainerGroupToMQL(azureTestRuntime(), &g)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionContainerInstanceServiceContainerGroup)
	assert.Equal(t, int64(4), got.ProfileRevision.Data)
	assert.True(t, got.CreatedFromStandbyPool.Data)
	assert.Contains(t, got.cacheProfileID, "containerGroupProfiles/p")
	assert.Equal(t, "System", got.IdentityDefaultAccess.Data)
	require.Len(t, got.IdentityAccessRules.Data, 2)
	rule := got.IdentityAccessRules.Data[1].(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupIdentityAccessRule)
	assert.Equal(t, "User", rule.Access.Data)
	identity, err := rule.managedIdentity()
	require.NoError(t, err)
	assert.Nil(t, identity, "a principal that is no resource ID has no managed identity")
	require.Len(t, got.SecretReferences.Data, 1)
	secret := got.SecretReferences.Data[0].(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupSecretReference)
	assert.Equal(t, "db", secret.Name.Data)
	assert.Equal(t, "https://v.vault.azure.net/secrets/db", secret.cacheSecretURI)
	require.Len(t, got.Containers.Data, 1)
	assert.Equal(t, map[string]any{"mode": "prod"}, got.Containers.Data[0].(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupContainer).ConfigMap.Data)
}

func TestAciProfileToMql(t *testing.T) {
	// Synthetic: a profile that carries a registry password, an account key and a secret volume; no target showed this.
	var p aci.ContainerGroupProfile
	require.NoError(t, json.Unmarshal([]byte(`{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerInstance/containerGroupProfiles/p", "name": "p", "properties": {
		"osType": "Linux", "revision": 3, "registeredRevisions": [1, 3],
		"containers": [{"name": "c", "properties": {"image": "nginx", "environmentVariables": [{"name": "TOKEN", "secureValue": "topsecret"}]}}],
		"initContainers": [{"name": "i", "properties": {"image": "busybox"}}, null],
		"imageRegistryCredentials": [{"server": "r.example.com", "username": "u", "password": "topsecret"}],
		"volumes": [{"name": "files", "azureFile": {"shareName": "s", "storageAccountName": "a", "storageAccountKey": "topsecret"}},
			{"name": "sec", "secret": {"key.pem": "topsecret"}}],
		"encryptionProperties": {"vaultBaseUrl": "https://v.vault.azure.net/", "keyName": "k", "keyVersion": "1"}
	}}`), &p))
	res, err := aciProfileToMql(azureTestRuntime(), &p)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile)
	assert.Equal(t, int64(3), got.Revision.Data)
	assert.Equal(t, []any{int64(1), int64(3)}, got.RegisteredRevisions.Data)
	assert.Equal(t, "https://v.vault.azure.net/keys/k/1", got.cacheEncryptionKeyURI)
	require.Len(t, got.InitContainers.Data, 1)
	require.Len(t, got.Containers.Data, 1)
	env := got.Containers.Data[0].(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupContainer).Env.Data
	published, err := json.Marshal([]any{got.ImageRegistryCredentials.Data, got.Volumes.Data, env})
	require.NoError(t, err)
	assert.NotContains(t, string(published), "topsecret")
	assert.Contains(t, string(published), "r.example.com")
	assert.Contains(t, string(published), "key.pem")
	assert.Contains(t, string(published), "TOKEN")
}

func TestAciNGroupToMql(t *testing.T) {
	// Synthetic: a rolling NGroup over two revisions of one profile; no target showed this.
	var g aci.NGroup
	require.NoError(t, json.Unmarshal([]byte(`{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerInstance/ngroups/n", "name": "n", "zones": ["1", "2"], "properties": {
		"elasticProfile": {"desiredCount": 5, "containerGroupNamingPolicy": {"guidNamingPolicy": {"prefix": "web-"}}},
		"updateProfile": {"updateMode": "Rolling", "rollingUpdateProfile": {"maxBatchPercent": 20, "inPlaceUpdate": false}},
		"containerGroupProfiles": [
			{"resource": {"id": "p"}, "revision": 1, "containerGroupProperties": {"subnetIds": [{"id": "subnet"}, null]}},
			{"resource": {"id": "p"}, "networkProfile": {"applicationGateway": {"resource": "gw"}}}]
	}}`), &g))
	res, err := aciNGroupToMql(azureTestRuntime(), &g)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionContainerInstanceServiceNGroup)
	assert.Equal(t, int64(5), got.DesiredCount.Data)
	assert.Equal(t, "web-", got.ContainerGroupNamePrefix.Data)
	assert.Equal(t, "Rolling", got.UpdateMode.Data)
	assert.Equal(t, int64(20), got.MaxBatchPercent.Data)
	assert.False(t, got.InPlaceUpdateEnabled.IsNull())
	assert.True(t, got.MaxUnhealthyPercent.IsNull())
	require.Len(t, got.Profiles.Data, 2)
	first := got.Profiles.Data[0].(*mqlAzureSubscriptionContainerInstanceServiceNGroupProfileUse)
	second := got.Profiles.Data[1].(*mqlAzureSubscriptionContainerInstanceServiceNGroupProfileUse)
	assert.Equal(t, int64(1), first.Revision.Data)
	assert.Equal(t, []string{"subnet"}, first.cacheSubnetIDs)
	assert.True(t, second.Revision.IsNull())
	assert.Equal(t, "gw", second.cacheGatewayID)
}

func TestAciSandboxGroupToMql(t *testing.T) {
	// Synthetic: a sandbox group in one subnet; no target showed this.
	var g aci.SandboxGroup
	require.NoError(t, json.Unmarshal([]byte(`{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerInstance/sandboxGroups/s", "name": "s", "location": "westeurope", "properties": {
		"provisioningState": "Succeeded", "managementResourceGroupId": "/subscriptions/s/resourceGroups/mrg",
		"networkProfile": {"subnets": [null, {"id": "subnet"}]}}}`), &g))
	res, err := aciSandboxGroupToMql(azureTestRuntime(), &g)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionContainerInstanceServiceSandboxGroup)
	assert.Equal(t, "Succeeded", got.ProvisioningState.Data)
	assert.Equal(t, []string{"subnet"}, got.cacheSubnetIDs)
	_, group := resourceGroupNameOf(got.cacheManagementGroupID)
	assert.Equal(t, "mrg", group)
}

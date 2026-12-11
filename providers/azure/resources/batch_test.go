// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	armbatch "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/batch/armbatch/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBatchAccountDataConversion(t *testing.T) {
	aadMode := armbatch.AuthenticationModeAAD
	sharedKeyMode := armbatch.AuthenticationModeSharedKey

	mockAccount := &armbatch.Account{
		ID:       new("/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Batch/batchAccounts/test-account"),
		Name:     new("test-account"),
		Type:     new("Microsoft.Batch/batchAccounts"),
		Location: new("eastus"),
		Identity: &armbatch.AccountIdentity{
			Type:        ptr(armbatch.ResourceIdentityTypeSystemAssigned),
			PrincipalID: new("principal-123"),
			TenantID:    new("tenant-456"),
		},
		Properties: &armbatch.AccountProperties{
			AccountEndpoint:                       new("test-account.eastus.batch.azure.com"),
			ProvisioningState:                     ptr(armbatch.ProvisioningStateSucceeded),
			PoolAllocationMode:                    ptr(armbatch.PoolAllocationModeBatchService),
			PublicNetworkAccess:                   ptr(armbatch.PublicNetworkAccessTypeEnabled),
			NodeManagementEndpoint:                new("https://test-account.eastus.service.batch.azure.com"),
			ActiveJobAndJobScheduleQuota:          new(int32(300)),
			DedicatedCoreQuota:                    new(int32(500)),
			DedicatedCoreQuotaPerVMFamilyEnforced: new(true),
			LowPriorityCoreQuota:                  new(int32(100)),
			PoolQuota:                             new(int32(64)),
			AllowedAuthenticationModes: []*armbatch.AuthenticationMode{
				&aadMode,
				&sharedKeyMode,
			},
		},
		Tags: map[string]*string{
			"Environment": new("Test"),
			"Team":        new("Platform"),
		},
	}

	t.Run("FullDataConversion", func(t *testing.T) {
		rawData, err := createBatchAccountRawData(mockAccount)
		assert.NoError(t, err)
		assert.NotNil(t, rawData)

		assert.Equal(t, "/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Batch/batchAccounts/test-account", rawData["id"].Value)
		assert.Equal(t, "test-account", rawData["name"].Value)
		assert.Equal(t, "Microsoft.Batch/batchAccounts", rawData["type"].Value)
		assert.Equal(t, "eastus", rawData["location"].Value)

		// String fields
		assert.Equal(t, "test-account.eastus.batch.azure.com", rawData["accountEndpoint"].Value)
		assert.Equal(t, "https://test-account.eastus.service.batch.azure.com", rawData["nodeManagementEndpoint"].Value)

		// Enum fields converted to strings
		assert.Equal(t, "Succeeded", rawData["provisioningState"].Value)
		assert.Equal(t, "BatchService", rawData["poolAllocationMode"].Value)
		assert.Equal(t, "Enabled", rawData["publicNetworkAccess"].Value)

		// Quota fields
		assert.Equal(t, int64(300), rawData["activeJobAndJobScheduleQuota"].Value)
		assert.Equal(t, int64(500), rawData["dedicatedCoreQuota"].Value)
		assert.Equal(t, int64(100), rawData["lowPriorityCoreQuota"].Value)
		assert.Equal(t, int64(64), rawData["poolQuota"].Value)
		assert.Equal(t, true, rawData["dedicatedCoreQuotaPerVmFamilyEnforced"].Value)

		// Array of enums
		authModes := rawData["allowedAuthenticationModes"].Value.([]any)
		assert.Len(t, authModes, 2)
		assert.Equal(t, "AAD", authModes[0])
		assert.Equal(t, "SharedKey", authModes[1])

		// Dict fields
		assert.NotNil(t, rawData["properties"].Value)
		assert.NotNil(t, rawData["tags"].Value)
		assert.Equal(t, "principal-123", rawData["principalId"].Value)
	})

	t.Run("EnumConversions", func(t *testing.T) {
		provisioningState := string(*mockAccount.Properties.ProvisioningState)
		assert.Equal(t, "Succeeded", provisioningState)

		poolAllocationMode := string(*mockAccount.Properties.PoolAllocationMode)
		assert.Equal(t, "BatchService", poolAllocationMode)

		publicNetworkAccess := string(*mockAccount.Properties.PublicNetworkAccess)
		assert.Equal(t, "Enabled", publicNetworkAccess)
	})

	t.Run("NilOptionalFields", func(t *testing.T) {
		minimalAccount := &armbatch.Account{
			ID:       new("/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Batch/batchAccounts/minimal"),
			Name:     new("minimal"),
			Type:     new("Microsoft.Batch/batchAccounts"),
			Location: new("westus"),
			Properties: &armbatch.AccountProperties{
				ProvisioningState: ptr(armbatch.ProvisioningStateSucceeded),
			},
		}

		rawData, err := createBatchAccountRawData(minimalAccount)
		assert.NoError(t, err)
		assert.NotNil(t, rawData)

		// Nil optional fields
		assert.Nil(t, rawData["accountEndpoint"].Value)
		assert.Nil(t, rawData["poolAllocationMode"].Value)
		assert.Nil(t, rawData["publicNetworkAccess"].Value)
		assert.Nil(t, rawData["nodeManagementEndpoint"].Value)
		assert.Nil(t, rawData["activeJobAndJobScheduleQuota"].Value)
		assert.Nil(t, rawData["dedicatedCoreQuota"].Value)
		assert.Nil(t, rawData["lowPriorityCoreQuota"].Value)
		assert.Nil(t, rawData["poolQuota"].Value)
		assert.Nil(t, rawData["dedicatedCoreQuotaPerVmFamilyEnforced"].Value)
		assert.Nil(t, rawData["allowedAuthenticationModes"].Value)
		assert.Nil(t, rawData["networkProfile"].Value)
		assert.Nil(t, rawData["privateEndpointConnections"].Value)
		assert.Nil(t, rawData["dedicatedCoreQuotaPerVmFamily"].Value)

		// Nil identity
		assert.Equal(t, "", rawData["principalId"].Value)

		// Present fields still work
		assert.Equal(t, "Succeeded", rawData["provisioningState"].Value)
	})

	t.Run("NilProperties", func(t *testing.T) {
		noPropsAccount := &armbatch.Account{
			ID:       new("/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Batch/batchAccounts/no-props"),
			Name:     new("no-props"),
			Type:     new("Microsoft.Batch/batchAccounts"),
			Location: new("westus"),
		}

		rawData, err := createBatchAccountRawData(noPropsAccount)
		assert.NoError(t, err)
		assert.NotNil(t, rawData)

		assert.Equal(t, "no-props", rawData["name"].Value)
		assert.Nil(t, rawData["properties"].Value)
		assert.Nil(t, rawData["provisioningState"].Value)
	})
}

func TestBatchPoolDataConversion(t *testing.T) {
	mockPool := &armbatch.Pool{
		ID:   new("/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Batch/batchAccounts/test-account/pools/test-pool"),
		Name: new("test-pool"),
		Type: new("Microsoft.Batch/batchAccounts/pools"),
		Etag: new("W/\"0x8D12345678\""),
		Properties: &armbatch.PoolProperties{
			VMSize:            new("Standard_D2s_v3"),
			ProvisioningState: ptr(armbatch.PoolProvisioningStateSucceeded),
			DeploymentConfiguration: &armbatch.DeploymentConfiguration{
				VirtualMachineConfiguration: &armbatch.VirtualMachineConfiguration{
					NodeAgentSKUID: new("batch.node.ubuntu 22.04"),
					ImageReference: &armbatch.ImageReference{
						Publisher: new("canonical"),
						Offer:     new("0001-com-ubuntu-server-jammy"),
						SKU:       new("22_04-lts"),
						Version:   new("latest"),
					},
				},
			},
		},
	}

	t.Run("FullDataConversion", func(t *testing.T) {
		rawData, err := createBatchPoolRawData(azureTestRuntime(), mockPool)
		assert.NoError(t, err)
		assert.NotNil(t, rawData)

		assert.Equal(t, "/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Batch/batchAccounts/test-account/pools/test-pool", rawData["id"].Value)
		assert.Equal(t, "test-pool", rawData["name"].Value)
		assert.Equal(t, "Microsoft.Batch/batchAccounts/pools", rawData["type"].Value)
		assert.Equal(t, "W/\"0x8D12345678\"", rawData["etag"].Value)
		assert.Equal(t, "Standard_D2s_v3", rawData["vmSize"].Value)
		assert.Equal(t, "Succeeded", rawData["provisioningState"].Value)

		// Dict fields
		assert.NotNil(t, rawData["properties"].Value)
		assert.NotNil(t, rawData["deploymentConfiguration"].Value)
		assert.NotNil(t, rawData["virtualMachineConfiguration"].Value)
	})

	t.Run("NilOptionalFields", func(t *testing.T) {
		minimalPool := &armbatch.Pool{
			ID:   new("/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Batch/batchAccounts/test-account/pools/minimal"),
			Name: new("minimal"),
			Type: new("Microsoft.Batch/batchAccounts/pools"),
		}

		rawData, err := createBatchPoolRawData(azureTestRuntime(), minimalPool)
		assert.NoError(t, err)
		assert.NotNil(t, rawData)

		assert.Equal(t, "minimal", rawData["name"].Value)
		assert.Nil(t, rawData["etag"].Value)
		assert.Nil(t, rawData["properties"].Value)
		assert.Nil(t, rawData["identity"].Value)
		assert.Nil(t, rawData["deploymentConfiguration"].Value)
		assert.Nil(t, rawData["virtualMachineConfiguration"].Value)
		assert.Nil(t, rawData["vmSize"].Value)
		assert.Nil(t, rawData["provisioningState"].Value)
	})
}

func TestBatchNetworkAccessFields(t *testing.T) {
	t.Run("no network profile", func(t *testing.T) {
		// Synthetic: an account without a network profile.
		got := batchNetworkAccessFields(nil)
		assert.Nil(t, got.accountDefaultAction)
		assert.Equal(t, []any{}, got.accountIPRules)
		assert.Nil(t, got.nodeManagementDefaultAction)
		assert.Equal(t, []any{}, got.nodeManagementIPRules)
	})
	t.Run("account endpoint restricted, node management unset", func(t *testing.T) {
		// Synthetic: one endpoint with rules (including empty entries), the
		// other without a profile.
		got := batchNetworkAccessFields(&armbatch.NetworkProfile{
			AccountAccess: &armbatch.EndpointAccessProfile{
				DefaultAction: ptr(armbatch.EndpointAccessDefaultActionDeny),
				IPRules: []*armbatch.IPRule{
					{Action: ptr("Allow"), Value: ptr("203.0.113.0/24")},
					nil,
					{Action: ptr("Allow")},
					{Action: ptr("Allow"), Value: ptr("198.51.100.7")},
				},
			},
		})
		assert.Equal(t, "Deny", *got.accountDefaultAction)
		assert.Equal(t, []any{"203.0.113.0/24", "198.51.100.7"}, got.accountIPRules)
		assert.Nil(t, got.nodeManagementDefaultAction)
		assert.Equal(t, []any{}, got.nodeManagementIPRules)
	})
}

func TestExtractBatchPoolScaleProfile(t *testing.T) {
	t.Run("fully populated pool decoded from JSON", func(t *testing.T) {
		// Synthetic: every setting present, in the ARM wire shape; no target
		// showed this. Decoding through the SDK makes a wrong JSON path fail.
		body := `{
		  "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Batch/batchAccounts/a/pools/p",
		  "name": "p",
		  "properties": {
		    "vmSize": "Mix",
		    "deploymentConfiguration": {
		      "virtualMachineConfiguration": {
		        "nodeAgentSkuId": "batch.node.ubuntu 22.04",
		        "resiliencyPolicy": {
		          "zoneAllocationPolicy": {
		            "maxZoneCount": 2,
		            "maxInstancePercentPerZonePolicy": {"enabled": true, "value": 60}
		          }
		        },
		        "placement": {"zonePlacementPolicy": "Auto"},
		        "hardwareProfile": {"vmSizeProperties": {"vCPUsPerCore": 1, "vCPUsAvailable": 4}}
		      }
		    },
		    "vmSkuProfile": {
		      "allocationStrategy": "Prioritized",
		      "vmSizes": [
		        {"name": "Standard_D8s_v5", "rank": 2},
		        {"name": "Standard_E8s_v5", "rank": 0},
		        {"name": "Standard_F8s_v2", "rank": 1}
		      ]
		    }
		  }
		}`
		var pool armbatch.Pool
		require.NoError(t, json.Unmarshal([]byte(body), &pool))

		got := extractBatchPoolScaleProfile(pool.Properties)
		require.NotNil(t, got.zoneMaxCount)
		assert.Equal(t, int32(2), *got.zoneMaxCount)
		require.NotNil(t, got.zoneMaxInstancePercentEnabled)
		assert.True(t, *got.zoneMaxInstancePercentEnabled)
		require.NotNil(t, got.zoneMaxInstancePercent)
		assert.Equal(t, int32(60), *got.zoneMaxInstancePercent)
		require.NotNil(t, got.zonePlacementPolicy)
		assert.Equal(t, "Auto", *got.zonePlacementPolicy)
		require.NotNil(t, got.vCPUsPerCore)
		assert.Equal(t, int32(1), *got.vCPUsPerCore)
		require.NotNil(t, got.vCPUsAvailable)
		assert.Equal(t, int32(4), *got.vCPUsAvailable)
		require.NotNil(t, got.vmSkuAllocationStrategy)
		assert.Equal(t, "Prioritized", *got.vmSkuAllocationStrategy)
		assert.Equal(t, []any{"Standard_E8s_v5", "Standard_F8s_v2", "Standard_D8s_v5"}, got.vmSkus)

		// The same values reach the resource arguments.
		raw, err := createBatchPoolRawData(azureTestRuntime(), &pool)
		require.NoError(t, err)
		assert.Equal(t, int64(2), raw["zoneMaxCount"].Value)
		assert.Equal(t, true, raw["zoneMaxInstancePercentEnabled"].Value)
		assert.Equal(t, int64(60), raw["zoneMaxInstancePercent"].Value)
		assert.Equal(t, "Auto", raw["zonePlacementPolicy"].Value)
		assert.Equal(t, int64(1), raw["vCPUsPerCore"].Value)
		assert.Equal(t, int64(4), raw["vCPUsAvailable"].Value)
		assert.Equal(t, "Prioritized", raw["vmSkuAllocationStrategy"].Value)
		assert.Equal(t, []any{"Standard_E8s_v5", "Standard_F8s_v2", "Standard_D8s_v5"}, raw["vmSkus"].Value)
	})

	t.Run("pool without properties", func(t *testing.T) {
		// Synthetic: a pool body with no properties; no target showed this.
		raw, err := createBatchPoolRawData(azureTestRuntime(), &armbatch.Pool{Name: new("p")})
		require.NoError(t, err)
		for _, k := range []string{"zoneMaxCount", "zoneMaxInstancePercentEnabled", "zoneMaxInstancePercent",
			"zonePlacementPolicy", "vCPUsPerCore", "vCPUsAvailable", "vmSkuAllocationStrategy"} {
			assert.Nil(t, raw[k].Value, k)
		}
		assert.Equal(t, []any{}, raw["vmSkus"].Value)
	})

	t.Run("pool with no deploymentConfiguration", func(t *testing.T) {
		// Synthetic: a pool created before these features; no target showed this.
		got := extractBatchPoolScaleProfile(&armbatch.PoolProperties{VMSize: new("Standard_D2s_v3")})
		assert.Nil(t, got.zoneMaxCount)
		assert.Nil(t, got.zoneMaxInstancePercentEnabled)
		assert.Nil(t, got.zoneMaxInstancePercent)
		assert.Nil(t, got.zonePlacementPolicy)
		assert.Nil(t, got.vCPUsPerCore)
		assert.Nil(t, got.vCPUsAvailable)
		assert.Nil(t, got.vmSkuAllocationStrategy)
		assert.Equal(t, []any{}, got.vmSkus)
	})

	t.Run("partial nesting", func(t *testing.T) {
		// Synthetic: zone count set without a per-zone cap, empty hardware
		// profile, VM SKU profile without a strategy; no target showed this.
		got := extractBatchPoolScaleProfile(&armbatch.PoolProperties{
			DeploymentConfiguration: &armbatch.DeploymentConfiguration{
				VirtualMachineConfiguration: &armbatch.VirtualMachineConfiguration{
					ResiliencyPolicy: &armbatch.ResiliencyPolicy{
						ZoneAllocationPolicy: &armbatch.ZoneAllocationPolicy{MaxZoneCount: new(int32(3))},
					},
					Placement:       &armbatch.Placement{},
					HardwareProfile: &armbatch.HardwareProfile{},
				},
			},
			VMSKUProfile: &armbatch.VirtualMachineSKUProfile{
				VMSizes: []*armbatch.VirtualMachineSKUProfileVMSize{nil, {Rank: new(int32(0))}, {Name: new("Standard_D4s_v5")}},
			},
		})
		require.NotNil(t, got.zoneMaxCount)
		assert.Equal(t, int32(3), *got.zoneMaxCount)
		assert.Nil(t, got.zoneMaxInstancePercentEnabled)
		assert.Nil(t, got.zoneMaxInstancePercent)
		assert.Nil(t, got.zonePlacementPolicy)
		assert.Nil(t, got.vCPUsPerCore)
		assert.Nil(t, got.vCPUsAvailable)
		assert.Nil(t, got.vmSkuAllocationStrategy)
		assert.Equal(t, []any{"Standard_D4s_v5"}, got.vmSkus)
	})

	t.Run("unranked sizes keep API order", func(t *testing.T) {
		// Synthetic: LowestPrice profile, where ranks are omitted; no target showed this.
		got := extractBatchPoolScaleProfile(&armbatch.PoolProperties{
			VMSKUProfile: &armbatch.VirtualMachineSKUProfile{
				AllocationStrategy: ptr(armbatch.VirtualMachineSKUAllocationStrategyLowestPrice),
				VMSizes: []*armbatch.VirtualMachineSKUProfileVMSize{
					{Name: new("Standard_F8s_v2")},
					{Name: new("Standard_D8s_v5")},
					{Name: new("Standard_E8s_v5")},
				},
			},
		})
		require.NotNil(t, got.vmSkuAllocationStrategy)
		assert.Equal(t, "LowestPrice", *got.vmSkuAllocationStrategy)
		assert.Equal(t, []any{"Standard_F8s_v2", "Standard_D8s_v5", "Standard_E8s_v5"}, got.vmSkus)
	})
}

func TestBatchIdentityType(t *testing.T) {
	// Synthetic: identity block present and absent.
	assert.Nil(t, batchIdentityType(nil))
	assert.Equal(t, "SystemAssigned", *batchIdentityType(&armbatch.AccountIdentity{Type: ptr(armbatch.ResourceIdentityTypeSystemAssigned)}))
}

// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	ml "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/machinelearning/armmachinelearning/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestMlModelVersionToMql(t *testing.T) {
	// Synthetic: a model whose URI carries a SAS token, with two datasets; no target showed this.
	var v ml.ModelVersion
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.MachineLearningServices/workspaces/ws/models/m/versions/3",
		"name": "3",
		"properties": {
			"modelType": "mlflow_model",
			"modelUri": "https://acct.blob.core.windows.net/models/m?sig=topsecret",
			"isArchived": false,
			"datasets": [{"id": "ds-1", "name": "train"}, null, {"id": "ds-2", "name": "eval"}]
		}}`), &v))
	res, err := mlModelVersionToMql(azureTestRuntime(), &v)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceModelVersion)
	assert.Equal(t, "3", got.Name.Data)
	assert.Equal(t, "mlflow_model", got.ModelType.Data)
	assert.NotContains(t, got.ModelUri.Data, "topsecret")
	assert.Contains(t, got.ModelUri.Data, "acct.blob.core.windows.net")
	assert.False(t, got.Archived.Data)
	assert.False(t, got.Archived.IsNull())
	assert.True(t, got.Anonymous.IsNull())
	require.Len(t, got.Datasets.Data, 2)
	assert.Equal(t, "eval", got.Datasets.Data[1].(*mqlAzureSubscriptionMachineLearningServiceWorkspaceModelVersionDataset).Name.Data)
}

func TestMlCapabilityHostToMql(t *testing.T) {
	// Synthetic: an agents capability host in a subnet; no target showed this.
	var h ml.CapabilityHost
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.MachineLearningServices/workspaces/ws/capabilityHosts/h",
		"name": "h",
		"properties": {
			"capabilityHostKind": "Agents",
			"customerSubnet": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s",
			"threadStorageConnections": ["cosmos"]
		}}`), &h))
	res, err := mlCapabilityHostToMql(azureTestRuntime(), &h)
	require.NoError(t, err)
	got := res.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceCapabilityHost)
	assert.Equal(t, "Agents", got.Kind.Data)
	assert.Equal(t, []any{"cosmos"}, got.ThreadStorageConnections.Data)
	assert.Empty(t, got.StorageConnections.Data)
	assert.Equal(t, "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s", *got.cacheSubnetId)
}

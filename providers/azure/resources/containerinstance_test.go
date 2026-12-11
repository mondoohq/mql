// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	aci "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerinstance/armcontainerinstance/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

// volumeDicts runs the same pipeline the containerGroup volumes field uses.
func volumeDicts(t *testing.T, volumes []*aci.Volume) []any {
	t.Helper()
	d, err := convert.JsonToDictSlice(redactedVolumes(volumes))
	require.NoError(t, err)
	return withLegacyAzureFileIdentityKey(d)
}

func azureFileDict(t *testing.T, volume any) map[string]any {
	t.Helper()
	vol, ok := volume.(map[string]any)
	require.True(t, ok)
	file, ok := vol["azureFile"].(map[string]any)
	require.True(t, ok)
	return file
}

func TestWithLegacyAzureFileIdentityKey(t *testing.T) {
	t.Run("both keys carry the client id", func(t *testing.T) {
		// Synthetic: an Azure File volume mounted with a user-assigned identity,
		// shaped like the API 2026-07-01 example; no target showed this.
		var vol aci.Volume
		require.NoError(t, json.Unmarshal([]byte(`{
			"name": "share",
			"azureFile": {
				"shareName": "data",
				"storageAccountName": "acct",
				"userManagedIdentityClientId": "11111111-2222-3333-4444-555555555555"
			}
		}`), &vol))

		dicts := volumeDicts(t, []*aci.Volume{&vol})
		require.Len(t, dicts, 1)
		file := azureFileDict(t, dicts[0])
		assert.Equal(t, "11111111-2222-3333-4444-555555555555", file["userManagedIdentityClientId"])
		assert.Equal(t, "11111111-2222-3333-4444-555555555555", file["userAssignedIdentityClientId"])
		assert.Equal(t, "data", file["shareName"])
	})

	t.Run("neither key when the volume has no identity", func(t *testing.T) {
		// Synthetic: an Azure File volume using a storage account key, plus
		// volumes of other types and a nil entry; no target showed this.
		dicts := volumeDicts(t, []*aci.Volume{
			{
				Name: to.Ptr("share"),
				AzureFile: &aci.AzureFileVolume{
					ShareName:          to.Ptr("data"),
					StorageAccountName: to.Ptr("acct"),
				},
			},
			{Name: to.Ptr("scratch"), EmptyDir: map[string]any{}},
			nil,
		})
		require.Len(t, dicts, 3)
		file := azureFileDict(t, dicts[0])
		assert.NotContains(t, file, "userManagedIdentityClientId")
		assert.NotContains(t, file, "userAssignedIdentityClientId")

		scratch, ok := dicts[1].(map[string]any)
		require.True(t, ok)
		assert.NotContains(t, scratch, "azureFile")
		assert.Nil(t, dicts[2])
	})
}

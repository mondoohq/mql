// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/servicebus/armservicebus/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateServiceBusNamespaceRawData(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	keySource := "Microsoft.KeyVault"
	tlsVersion := armservicebus.TLSVersionOne2

	ns := &armservicebus.SBNamespace{
		ID:       new("/subscriptions/s/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/ns1"),
		Name:     new("ns1"),
		Location: new("westeurope"),
		Tags:     map[string]*string{"env": new("prod")},
		Properties: &armservicebus.SBNamespaceProperties{
			CreatedAt:         &created,
			Status:            new("Active"),
			DisableLocalAuth:  new(true),
			MinimumTLSVersion: &tlsVersion,
			ZoneRedundant:     new(true),
			Encryption: &armservicebus.Encryption{
				KeySource:                       &keySource,
				RequireInfrastructureEncryption: new(true),
				KeyVaultProperties: []*armservicebus.KeyVaultProperties{
					{KeyName: new("cmk1")},
				},
			},
		},
	}

	raw, err := createServiceBusNamespaceRawData(azureTestRuntime(), ns)
	require.NoError(t, err)

	assert.Equal(t, "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/ns1", raw["id"].Value)
	assert.Equal(t, "ns1", raw["name"].Value)
	assert.Equal(t, "Active", raw["status"].Value)
	assert.Equal(t, true, raw["disableLocalAuth"].Value)
	assert.Equal(t, "1.2", raw["minimumTlsVersion"].Value)
	assert.Equal(t, true, raw["zoneRedundant"].Value)
	assert.Equal(t, "Microsoft.KeyVault", raw["cmkKeySource"].Value)
	assert.Equal(t, true, raw["requireInfrastructureEncryption"].Value)
	assert.Len(t, raw["cmkKeys"].Value, 1)
	assert.Equal(t, &created, raw["creationTime"].Value)
}

// A namespace whose properties omit the TLS floor reports an empty string, so
// a content check that requires "1.2" or "1.3" fails it rather than passing.
func TestCreateServiceBusNamespaceRawDataNoTLSVersion(t *testing.T) {
	ns := &armservicebus.SBNamespace{
		ID:         new("/subscriptions/s/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/ns2"),
		Name:       new("ns2"),
		Properties: &armservicebus.SBNamespaceProperties{},
	}

	raw, err := createServiceBusNamespaceRawData(azureTestRuntime(), ns)
	require.NoError(t, err)
	assert.Equal(t, "", raw["minimumTlsVersion"].Value)
}

func TestServiceBusNamespaceEncryptionKeyURIs(t *testing.T) {
	t.Run("customer-managed keys", func(t *testing.T) {
		// Synthetic: the encryption block as the Service Bus REST reference
		// documents it; no target showed this.
		var props armservicebus.SBNamespaceProperties
		require.NoError(t, json.Unmarshal([]byte(`{
			"encryption": {
				"keySource": "Microsoft.KeyVault",
				"keyVaultProperties": [
					{"keyName": "sb-cmk", "keyVaultUri": "https://sbvault.vault.azure.net/", "keyVersion": "0123abcd"},
					{"keyName": "sb-cmk2", "keyVaultUri": "https://sbvault.vault.azure.net/"}
				]
			}
		}`), &props))
		assert.Equal(t, []string{
			"https://sbvault.vault.azure.net/keys/sb-cmk/0123abcd",
			"https://sbvault.vault.azure.net/keys/sb-cmk2",
		}, serviceBusNamespaceEncryptionKeyURIs(&props))
	})

	t.Run("Microsoft-managed keys", func(t *testing.T) {
		// Synthetic: a namespace without an encryption block.
		assert.Empty(t, serviceBusNamespaceEncryptionKeyURIs(&armservicebus.SBNamespaceProperties{}))
		assert.Empty(t, serviceBusNamespaceEncryptionKeyURIs(nil))
	})
}

func TestCreateServiceBusNamespaceRawDataGeoReplication(t *testing.T) {
	// Synthetic: a Premium namespace replicated to a second region; no target showed this.
	var ns armservicebus.SBNamespace
	require.NoError(t, json.Unmarshal([]byte(`{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/geo", "properties": {
		"premiumMessagingPartitions": 2,
		"platformCapabilities": {"confidentialCompute": {"mode": "Disabled"}},
		"geoDataReplication": {"maxReplicationLagDurationInSeconds": 0, "locations": [
			{"locationName": "westeurope", "roleType": "Primary"}, null, {"locationName": "northeurope", "roleType": "Secondary"}]}
	}}`), &ns))
	raw, err := createServiceBusNamespaceRawData(azureTestRuntime(), &ns)
	require.NoError(t, err)
	assert.Equal(t, int64(2), raw["messagingPartitionCount"].Value)
	assert.Equal(t, false, raw["confidentialComputeEnabled"].Value)
	assert.Equal(t, int64(0), raw["geoReplicationMaxLagSeconds"].Value)
	replicas := raw["geoReplicaLocations"].Value.([]any)
	require.Len(t, replicas, 2)
	second := replicas[1].(*mqlAzureSubscriptionServiceBusServiceNamespaceReplicaLocation)
	assert.Equal(t, "northeurope", second.Location.Data)
	assert.Equal(t, "Secondary", second.Role.Data)

	// Synthetic: a namespace without any of the settings; no target showed this.
	raw, err = createServiceBusNamespaceRawData(azureTestRuntime(), &armservicebus.SBNamespace{})
	require.NoError(t, err)
	assert.Nil(t, raw["confidentialComputeEnabled"].Value)
	assert.Nil(t, raw["geoReplicationMaxLagSeconds"].Value)
	assert.Empty(t, raw["geoReplicaLocations"].Value)
}

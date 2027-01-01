// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	network "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v13"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestAppGatewayL4BackendSettings(t *testing.T) {
	// Synthetic: a TLS backend setting whose probe reference differs in case
	// from the probe's own ID, next to one with the default probe; no target showed this.
	var props network.ApplicationGatewayPropertiesFormat
	require.NoError(t, json.Unmarshal([]byte(`{
		"probes": [null, {"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw/probes/tls",
			"name": "tls",
			"properties": {"protocol": "Tls", "interval": 30, "serverNameIndication": "db.example.com",
				"pickServerNameIndicationFromBackendSettings": false, "match": {"statusCodes": ["200-399"]}}}],
		"backendSettingsCollection": [
			{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw/backendSettingsCollection/a", "name": "a",
			 "properties": {"protocol": "Tls", "port": 5432, "validateCertChainAndExpiry": false,
				"probe": {"id": "/subscriptions/s/resourceGroups/RG/providers/Microsoft.Network/applicationGateways/gw/probes/TLS"}}},
			{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw/backendSettingsCollection/b", "name": "b", "properties": {"protocol": "Tcp"}}
		]}`), &props))
	gw := &mqlAzureSubscriptionNetworkServiceApplicationGateway{MqlRuntime: azureTestRuntime()}
	gw.cacheProperties = &props

	probes, err := gw.probes()
	require.NoError(t, err)
	require.Len(t, probes, 1)

	settings, err := gw.l4BackendSettings()
	require.NoError(t, err)
	require.Len(t, settings, 2)
	a := settings[0].(*mqlAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSetting)
	assert.Equal(t, int64(5432), a.Port.Data)
	assert.False(t, a.ValidateCertChainAndExpiry.Data)
	assert.False(t, a.ValidateCertChainAndExpiry.IsNull())
	assert.True(t, a.ValidateSNI.IsNull())
	probe, err := a.probe()
	require.NoError(t, err)
	require.NotNil(t, probe)
	assert.Equal(t, "db.example.com", probe.ServerNameIndication.Data)
	assert.Equal(t, int64(30), probe.IntervalSeconds.Data)
	assert.Equal(t, []any{"200-399"}, probe.MatchStatusCodes.Data)

	b := settings[1].(*mqlAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSetting)
	probe, err = b.probe()
	require.NoError(t, err)
	assert.Nil(t, probe)
	assert.True(t, b.Probe.IsNull())
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/iothub/armiothub/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIotHubIPFilterRuleID(t *testing.T) {
	// Synthetic: hub ID and rule names shaped like the IoT Hub ARM API returns them.
	hub := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Devices/IotHubs/hub1"
	named := "allow-office"
	empty := ""
	assert.Equal(t, hub+"/ipFilterRules/allow-office", iotHubIPFilterRuleID(hub, 3, &named))
	// The ID does not move when the rule's position changes.
	assert.Equal(t, iotHubIPFilterRuleID(hub, 0, &named), iotHubIPFilterRuleID(hub, 5, &named))
	assert.Equal(t, hub+"/ipFilterRules/#2", iotHubIPFilterRuleID(hub, 2, nil))
	assert.Equal(t, hub+"/ipFilterRules/#1", iotHubIPFilterRuleID(hub, 1, &empty))
}

func TestIotHubCertificateArgs(t *testing.T) {
	t.Run("listed CA certificate", func(t *testing.T) {
		// Measured: F1 IoT hub in eastus, 2026-12-09, after `az iot hub certificate
		// create` with a self-signed P-256 CA. The body of `az iot hub certificate
		// list`, with the certificate content shortened.
		var list armiothub.CertificateListDescription
		require.NoError(t, json.Unmarshal([]byte(`{"value": [{
			"etag": "IjFjMDM2NjZkLTAwMDAtMDEwMC0wMDAwLTZiMTlkNGUyMDAwMCI=",
			"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Devices/IotHubs/hub/certificates/ca-ec",
			"name": "ca-ec",
			"properties": {
				"CertificateAuthorityResourceId": null,
				"PolicyResourceId": null,
				"certificate": "MIIBZTCC",
				"created": "Wed, 09 Dec 2026 22:23:30 GMT",
				"expiry": "Fri, 08 Jan 2027 22:19:41 GMT",
				"isVerified": false,
				"subject": "mqlv-iot-ca-ec",
				"thumbprint": "E00BB29A668C32C497F2F6B0FA4FFC15707029F7",
				"updated": "Wed, 09 Dec 2026 22:23:30 GMT"
			},
			"type": "Microsoft.Devices/IotHubs/Certificates"
		}]}`), &list))
		require.Len(t, list.Value, 1)

		args := iotHubCertificateArgs(list.Value[0])
		assert.Equal(t, "ca-ec", args["name"].Value)
		assert.Equal(t, "mqlv-iot-ca-ec", args["subject"].Value)
		assert.Equal(t, "E00BB29A668C32C497F2F6B0FA4FFC15707029F7", args["thumbprint"].Value)
		assert.Equal(t, false, args["isVerified"].Value)
		expiry := time.Date(2027, 1, 8, 22, 19, 41, 0, time.UTC)
		assert.True(t, expiry.Equal(*args["expiry"].Value.(*time.Time)))
		created := time.Date(2026, 12, 9, 22, 23, 30, 0, time.UTC)
		assert.True(t, created.Equal(*args["created"].Value.(*time.Time)))
	})

	t.Run("certificate without properties", func(t *testing.T) {
		// Synthetic: a row with no properties block; no target showed this.
		args := iotHubCertificateArgs(&armiothub.CertificateDescription{ID: new("x"), Name: new("x")})
		for _, field := range []string{"subject", "thumbprint", "isVerified", "expiry", "created", "updated"} {
			assert.Nil(t, args[field].Value, field)
		}
	})
}

// Azure omits these properties from a hub created with default networking.
func TestIotHubNetworkDefaults(t *testing.T) {
	t.Run("omitted properties read as the documented defaults", func(t *testing.T) {
		pna, deviceSAS, moduleSAS, restrict := iotHubNetworkDefaults(&armiothub.Properties{})
		require.NotNil(t, pna)
		assert.Equal(t, "Enabled", *pna)
		for _, b := range []*bool{deviceSAS, moduleSAS, restrict} {
			require.NotNil(t, b)
			assert.False(t, *b)
		}
	})

	t.Run("returned properties are kept", func(t *testing.T) {
		disabled := armiothub.PublicNetworkAccessDisabled
		on := true
		pna, deviceSAS, moduleSAS, restrict := iotHubNetworkDefaults(&armiothub.Properties{
			PublicNetworkAccess:           &disabled,
			DisableDeviceSAS:              &on,
			DisableModuleSAS:              &on,
			RestrictOutboundNetworkAccess: &on,
		})
		assert.Equal(t, "Disabled", *pna)
		assert.True(t, *deviceSAS)
		assert.True(t, *moduleSAS)
		assert.True(t, *restrict)
	})
}

func TestIotHubEventStreamEndpoints(t *testing.T) {
	// Synthetic: the same endpoint name on two hubs; no target showed this.
	runtime := azureTestRuntime()
	hub := func(name, uri string) *mqlAzureSubscriptionIotServiceIotHub {
		h := &mqlAzureSubscriptionIotServiceIotHub{MqlRuntime: runtime}
		h.Id.Data = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Devices/IotHubs/" + name
		h.cacheEventStreams = []*armiothub.RoutingEventStreamProperties{nil, {
			Name: new("fabric"), EndpointURI: &uri, EntityPath: new("es_1"),
			Identity: &armiothub.ManagedIdentity{UserAssignedIdentity: new("/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u")},
		}}
		return h
	}
	a, err := hub("a", "sb://one.servicebus.windows.net/").eventStreamEndpoints()
	require.NoError(t, err)
	b, err := hub("b", "sb://two.servicebus.windows.net").eventStreamEndpoints()
	require.NoError(t, err)
	require.Len(t, a, 1)
	require.Len(t, b, 1)
	ea := a[0].(*mqlAzureSubscriptionIotServiceIotHubEventStreamEndpoint)
	eb := b[0].(*mqlAzureSubscriptionIotServiceIotHubEventStreamEndpoint)
	assert.Equal(t, "one.servicebus.windows.net", ea.EndpointHost.Data)
	assert.Equal(t, "two.servicebus.windows.net", eb.EndpointHost.Data)
	assert.Equal(t, "es_1", ea.EntityPath.Data)
	assert.Contains(t, ea.cacheIdentityId, "userAssignedIdentities/u")
}

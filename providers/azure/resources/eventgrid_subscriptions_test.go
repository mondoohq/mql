// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	eventgrid "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/eventgrid/armeventgrid/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEventGridCaCertificateArgs(t *testing.T) {
	t.Run("listed CA certificate", func(t *testing.T) {
		// Synthetic: the CA certificate shape from the Event Grid REST reference;
		// no namespace was scanned.
		var c eventgrid.CaCertificate
		require.NoError(t, json.Unmarshal([]byte(`{
			"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventGrid/namespaces/ns/caCertificates/devices-ca",
			"name": "devices-ca",
			"properties": {
				"description": "device fleet CA",
				"encodedCertificate": "LS0tLS1CRUdJTg==",
				"issueTimeInUtc": "2026-01-02T03:04:05Z",
				"expiryTimeInUtc": "2031-01-02T03:04:05Z",
				"provisioningState": "Succeeded"
			}
		}`), &c))

		args := eventGridCaCertificateArgs(&c)
		assert.Equal(t, "devices-ca", args["name"].Value)
		assert.Equal(t, "device fleet CA", args["description"].Value)
		assert.Equal(t, "Succeeded", args["provisioningState"].Value)
		assert.True(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Equal(*args["issueTime"].Value.(*time.Time)))
		assert.True(t, time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC).Equal(*args["expiryTime"].Value.(*time.Time)))
	})

	t.Run("certificate without properties", func(t *testing.T) {
		// Synthetic: a row with no properties block; no target showed this.
		args := eventGridCaCertificateArgs(&eventgrid.CaCertificate{ID: new("x"), Name: new("x")})
		for _, field := range []string{"description", "issueTime", "expiryTime", "provisioningState"} {
			assert.Nil(t, args[field].Value, field)
		}
	})
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: SAP Access Control connector with a nested client credential;
// no target showed this. Field names follow the SDK deserializers of
// externalSapAcConnectionInfo and clientCredentialAuthenticationInfo.
const sapAcConnectorJSON = `{
  "id": "0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9",
  "displayName": "SAP AC",
  "connectorType": "sapAc",
  "connectionInfo": {
    "@odata.type": "#microsoft.graph.externalSapAcConnectionInfo",
    "url": "https://ac.example.com/api",
    "systemId": "PRD100",
    "userIdentifier": "svc-entra",
    "subscriptionId": "3c4d5e6f-7081-4293-a4b5-c6d7e8f90123",
    "resourceGroup": "rg-identity",
    "keyVaultName": "kv-identity-prod",
    "authenticationInfo": {
      "@odata.type": "#microsoft.graph.clientCredentialAuthenticationInfo",
      "accessTokenUrl": "https://ac.example.com/oauth/token",
      "clientId": "sb-ac-integration",
      "secretName": "sap-ac-client-secret",
      "clientSecret": "NEVER-REPORT-THIS-VALUE"
    }
  }
}`

func TestConnectionArgs_SapAcMember(t *testing.T) {
	connector := parseConnector(t, sapAcConnectorJSON)
	require.NotNil(t, connector.GetConnectionInfo())
	assert.Equal(t, "sapAc", connectorTypeString(connector.GetConnectorType()))

	args := newMqlConnectionArgs("conn/connectionInfo", connector.GetConnectionInfo())

	assert.Equal(t, connectionInfoKindSapAc, rawString(t, args, "kind"))
	assert.Equal(t, "https://ac.example.com/api", rawString(t, args, "url"))
	assert.Equal(t, "PRD100", rawString(t, args, "systemId"))
	assert.Equal(t, "svc-entra", rawString(t, args, "userIdentifier"))
	assert.Equal(t, "3c4d5e6f-7081-4293-a4b5-c6d7e8f90123", rawString(t, args, "subscriptionId"))
	assert.Equal(t, "rg-identity", rawString(t, args, "resourceGroup"))
	assert.Equal(t, "kv-identity-prod", rawString(t, args, "keyVaultName"))
	assert.Equal(t, "https://ac.example.com/oauth/token", rawString(t, args, "accessTokenUrl"))
	assert.Equal(t, "sb-ac-integration", rawString(t, args, "clientId"))
	assert.Equal(t, "sap-ac-client-secret", rawString(t, args, "secretName"))

	for key, raw := range args {
		if value, ok := raw.Value.(string); ok {
			assert.False(t, strings.Contains(value, "NEVER-REPORT-THIS-VALUE"), "argument %q carries credential material", key)
		}
	}
}

// Synthetic: an SAP Access Control connection without authenticationInfo;
// no target showed this. The credential fields read null, not empty.
func TestConnectionArgs_SapAcWithoutAuthenticationInfo(t *testing.T) {
	info := models.NewExternalSapAcConnectionInfo()
	system := "PRD100"
	info.SetSystemId(&system)

	args := newMqlConnectionArgs("conn/connectionInfo", info)

	assert.Equal(t, connectionInfoKindSapAc, rawString(t, args, "kind"))
	assert.Equal(t, "PRD100", rawString(t, args, "systemId"))
	for _, key := range []string{"accessTokenUrl", "clientId", "secretName"} {
		assert.Equal(t, llx.NilData, args[key], "field %q should be null without authenticationInfo", key)
	}
}

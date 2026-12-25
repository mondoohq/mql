// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApiIntegrationRecord(t *testing.T) {
	// Synthetic: the documented record.
	var i apiIntegrationRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id": 1, "displayName": "CI", "enabled": true,
		"authorizationScopes": ["Auditor", "Deployer"], "accessTokenLifetimeSeconds": 300,
		"appType": "CLIENT_CREDENTIALS", "clientId": "c-1"}`), &i))
	require.NotNil(t, i.Enabled)
	require.NotNil(t, i.AccessTokenLifetimeSeconds)
	assert.True(t, *i.Enabled)
	assert.Equal(t, int64(300), *i.AccessTokenLifetimeSeconds)
	assert.Equal(t, int64(1), i.ID)
	assert.Equal(t, "CI", i.DisplayName)
	assert.Equal(t, "CLIENT_CREDENTIALS", i.AppType)
	assert.Equal(t, "c-1", i.ClientID)
	assert.Equal(t, []string{"Auditor", "Deployer"}, i.AuthorizationScopes)

	// Synthetic: an entry without a token lifetime has none, not 0.
	i = apiIntegrationRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"id": 2, "enabled": false, "appType": "NONE"}`), &i))
	assert.Nil(t, i.AccessTokenLifetimeSeconds)
	require.NotNil(t, i.Enabled)
	assert.False(t, *i.Enabled)
}

func TestApiRoleRecord(t *testing.T) {
	// Synthetic: the documented record.
	var r apiRoleRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id": "3", "displayName": "Auditor", "privileges": ["Read Computers"]}`), &r))
	assert.Equal(t, apiRoleRecord{ID: "3", DisplayName: "Auditor", Privileges: []string{"Read Computers"}}, r)
}

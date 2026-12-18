// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/akeyless/connection"
)

func TestGateways(t *testing.T) {
	// Synthetic: fixtures in fakeAPI, from the GwClusterIdentity model docs.
	root := newRoot(t, newTestRuntime(t, nil))
	list := root.GetGateways()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	gw := list.Data[0].(*mqlAkeylessGateway)

	assert.Equal(t, int64(7), gw.Id.Data)
	assert.Equal(t, "acme-gw", gw.Name.Data)
	assert.Equal(t, "Acme Gateway", gw.DisplayName.Data)
	assert.Equal(t, "https://gw.example.com:8000", gw.Url.Data)
	assert.Equal(t, "Running", gw.Status.Data)
	assert.Equal(t, []any{"cf-1"}, gw.CustomerFragmentIds.Data)
	assert.True(t, gw.LdapAuthEnabled.Data)
	assert.False(t, gw.KerberosAuthEnabled.Data)

	// Synthetic: an allowed access ID the account no longer lists is skipped.
	ams := gw.GetAllowedAuthMethods()
	require.NoError(t, ams.Error)
	require.Len(t, ams.Data, 1)
	assert.Equal(t, "p-apikey02", ams.Data[0].(*mqlAkeylessAuthMethod).AccessId.Data)

	key := gw.GetDefaultProtectionKey()
	require.NoError(t, key.Error)
	require.NotNil(t, key.Data)
	assert.Equal(t, int64(4001), key.Data.Id.Data)
}

func TestGatewayCacheID(t *testing.T) {
	// Synthetic: a cluster without an ID is keyed by its name, and a cluster
	// named like another cluster's ID does not share its cache entry.
	five := int64(5)
	byID := gatewayCacheID(&connection.Gateway{ID: &five, ClusterName: "a"})
	byName := gatewayCacheID(&connection.Gateway{ClusterName: "5"})
	assert.Equal(t, "akeyless.gateway/id/5", byID)
	assert.Equal(t, "akeyless.gateway/name/5", byName)
	assert.NotEqual(t, byID, byName)
}

func TestGatewayDefaultKeyUnset(t *testing.T) {
	// Synthetic: default_protection_key_id 0 means the account default key.
	root := newRoot(t, newTestRuntime(t, map[string]string{
		"list-gateways": `{"clusters": [{"id": 8, "cluster_name": "gw2", "default_protection_key_id": 0}]}`,
	}))
	list := root.GetGateways()
	require.NoError(t, list.Error)
	key := list.Data[0].(*mqlAkeylessGateway).GetDefaultProtectionKey()
	require.NoError(t, key.Error)
	assert.Nil(t, key.Data)
}

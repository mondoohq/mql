// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxyDefaultsDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/docs/connect/config-entries/proxy-defaults
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/config/proxy-defaults/global": {body: `{
		  "Kind":"proxy-defaults","Name":"global",
		  "Mode":"transparent","MutualTLSMode":"permissive",
		  "Config":{"protocol":"http","envoy_extra_static_clusters_json":"{}"},
		  "MeshGateway":{"Mode":"local"},
		  "TransparentProxy":{"OutboundListenerPort":15001,"DialedDirectly":true},
		  "Expose":{"Checks":true,"Paths":[{"Path":"/metrics","LocalPathPort":8080,"ListenerPort":21500,"Protocol":"http"}]},
		  "AccessLogs":{"Enabled":true,"Type":"stdout"},
		  "CreateIndex":10,"ModifyIndex":10}`},
	})
	entry, _, err := client.ConfigEntries().Get(consulapi.ProxyDefaults, consulapi.ProxyConfigGlobal, nil)
	require.NoError(t, err)
	pd, ok := entry.(*consulapi.ProxyConfigEntry)
	require.True(t, ok)

	assert.Equal(t, consulapi.ProxyModeTransparent, pd.Mode)
	assert.Equal(t, consulapi.MutualTLSModePermissive, pd.MutualTLSMode)
	assert.Equal(t, "http", proxyProtocol(pd.Config))
	assert.Equal(t, consulapi.MeshGatewayModeLocal, pd.MeshGateway.Mode)
	assert.Equal(t, map[string]any{"outboundListenerPort": int64(15001), "dialedDirectly": true}, transparentProxyDict(pd.TransparentProxy))
	assert.Equal(t, map[string]any{
		"checks": true,
		"paths": []any{map[string]any{
			"path": "/metrics", "localPathPort": int64(8080), "listenerPort": int64(21500), "protocol": "http",
		}},
	}, exposeDict(pd.Expose))
	require.NotNil(t, pd.AccessLogs)
	assert.True(t, pd.AccessLogs.Enabled)
}

func TestProxyDefaultsAbsent(t *testing.T) {
	// Synthetic: an agent with no proxy-defaults entry answers 404
	client := newRoutedClient(t, map[string]routedResponse{})
	_, _, err := client.ConfigEntries().Get(consulapi.ProxyDefaults, consulapi.ProxyConfigGlobal, nil)
	require.Error(t, err)
	assert.True(t, isNotFound(err))
}

func TestConfigEntryHelpersOnEmptyInput(t *testing.T) {
	// Synthetic: an entry setting none of the optional blocks
	assert.Equal(t, "", proxyProtocol(nil))
	assert.Equal(t, "", proxyProtocol(map[string]any{"protocol": 7}))
	assert.Equal(t, map[string]any{}, transparentProxyDict(nil))
	assert.Equal(t, map[string]any{}, destinationDict(nil))
	assert.Equal(t, map[string]any{"checks": false, "paths": []any{}}, exposeDict(consulapi.ExposeConfig{}))
	minVersion, ciphers := meshDirectional(nil)
	assert.Equal(t, "", minVersion)
	assert.Equal(t, []any{}, ciphers)
}

func TestMeshEntryDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/docs/connect/config-entries/mesh
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/config/mesh/mesh": {body: `{
		  "Kind":"mesh","Name":"mesh",
		  "TransparentProxy":{"MeshDestinationsOnly":true},
		  "AllowEnablingPermissiveMutualTLS":false,
		  "TLS":{"Incoming":{"TLSMinVersion":"TLSv1_2","CipherSuites":["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]},
		         "Outgoing":{"TLSMinVersion":"TLSv1_3"}},
		  "HTTP":{"SanitizeXForwardedClientCert":true,
		          "Incoming":{"RequestNormalization":{"InsecureDisablePathNormalization":true}}},
		  "Peering":{"PeerThroughMeshGateways":true},
		  "CreateIndex":11,"ModifyIndex":11}`},
	})
	entry, _, err := client.ConfigEntries().Get(consulapi.MeshConfig, consulapi.MeshConfigMesh, nil)
	require.NoError(t, err)
	mesh, ok := entry.(*consulapi.MeshConfigEntry)
	require.True(t, ok)

	assert.True(t, mesh.TransparentProxy.MeshDestinationsOnly)
	require.NotNil(t, mesh.TLS)
	inMin, inCiphers := meshDirectional(mesh.TLS.Incoming)
	assert.Equal(t, "TLSv1_2", inMin)
	assert.Equal(t, []any{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, inCiphers)
	outMin, outCiphers := meshDirectional(mesh.TLS.Outgoing)
	assert.Equal(t, "TLSv1_3", outMin)
	assert.Equal(t, []any{}, outCiphers)
	require.NotNil(t, mesh.HTTP)
	assert.True(t, mesh.HTTP.SanitizeXForwardedClientCert)
	assert.True(t, mesh.HTTP.Incoming.RequestNormalization.InsecureDisablePathNormalization)
	assert.True(t, mesh.Peering.PeerThroughMeshGateways)
}

func TestServiceDefaultsListDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/docs/connect/config-entries/service-defaults
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/config/service-defaults": {body: `[
		  {"Kind":"service-defaults","Name":"web","Protocol":"http","MutualTLSMode":"strict",
		   "MaxInboundConnections":100,"LocalConnectTimeoutMs":5000,"LocalRequestTimeoutMs":15000,
		   "BalanceInboundConnections":"exact_balance"},
		  {"Kind":"service-defaults","Name":"example-api","Protocol":"tcp",
		   "Destination":{"Addresses":["api.example.com"],"Port":443}}
		]`},
	})
	entries, _, err := client.ConfigEntries().List(consulapi.ServiceDefaults, nil)
	require.NoError(t, err)
	require.Len(t, entries, 2)

	web := entries[0].(*consulapi.ServiceConfigEntry)
	assert.Equal(t, "http", web.Protocol)
	assert.Equal(t, consulapi.MutualTLSModeStrict, web.MutualTLSMode)
	assert.Equal(t, 100, web.MaxInboundConnections)
	assert.Equal(t, "exact_balance", web.BalanceInboundConnections)
	assert.Equal(t, map[string]any{}, destinationDict(web.Destination))

	api := entries[1].(*consulapi.ServiceConfigEntry)
	assert.Equal(t, map[string]any{"addresses": []any{"api.example.com"}, "port": int64(443)}, destinationDict(api.Destination))
}

func TestConfigEntryID(t *testing.T) {
	// Synthetic: one service name repeats across Enterprise namespaces
	assert.NotEqual(t,
		configEntryID(consulapi.ServiceDefaults, "default", "team-a", "web"),
		configEntryID(consulapi.ServiceDefaults, "default", "team-b", "web"))
	assert.NotEqual(t,
		configEntryID(consulapi.ServiceDefaults, "", "", "web"),
		configEntryID(consulapi.ProxyDefaults, "", "", "web"))
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
)

// Synthetic: the fixture has one route of each Gateway API kind, each
// routing to its own Service. The same objects were applied to a cluster
// running Envoy Gateway to check the live result matches.
func TestGatewayRouteExposurePods(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/gateway_route_backends.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	k8sObj, err := NewResource(runtime, "k8s", map[string]*llx.RawData{})
	require.NoError(t, err)
	exps := k8sObj.(*mqlK8s).GetNetworkExposures()
	require.NoError(t, exps.Error)

	got := map[string][]string{}
	for i := range exps.Data {
		e := exps.Data[i].(*mqlK8sNetworkExposure)
		pods := e.GetPods()
		require.NoError(t, pods.Error)
		got[e.SourceKind.Data+"/"+e.Name.Data] = mqlResourceNames(t, pods.Data)
	}

	want := map[string][]string{
		"HTTPRoute/http-route": {"http-svc-1"},
		"GRPCRoute/grpc-route": {"grpc-svc-1"},
		"TLSRoute/tls-route":   {"tls-svc-1"},
		"TCPRoute/tcp-route":   {"tcp-svc-1", "tcp-standby-1"},
		"UDPRoute/udp-route":   {"udp-svc-1"},
	}
	for key, pods := range want {
		require.Contains(t, got, key)
		assert.ElementsMatch(t, pods, got[key], key)
	}
}

// Synthetic: a route exposure reaches the pods of a Service in another
// namespace only when a ReferenceGrant there allows the route's kind and names
// the Service.
func TestGatewayRouteExposurePodsReferenceGrant(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/gateway_route_grants.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	k8sObj, err := NewResource(runtime, "k8s", map[string]*llx.RawData{})
	require.NoError(t, err)
	exps := k8sObj.(*mqlK8s).GetNetworkExposures()
	require.NoError(t, exps.Error)

	got := map[string][]string{}
	for i := range exps.Data {
		e := exps.Data[i].(*mqlK8sNetworkExposure)
		if e.SourceKind.Data == "Gateway" {
			continue
		}
		pods := e.GetPods()
		require.NoError(t, pods.Error)
		got[e.SourceKind.Data+"/"+e.Name.Data] = mqlResourceNames(t, pods.Data)
	}

	assert.Equal(t, map[string][]string{
		"HTTPRoute/granted":   {"api-1"},
		"HTTPRoute/not-named": {},
		"UDPRoute/wrong-kind": {},
	}, got)
}

// Synthetic: rules without backendRefs, a non-Service backend and a route
// with no spec yield no Service backends.
func TestGatewayRouteBackendRefs(t *testing.T) {
	refs := gatewayRouteBackendRefs(map[string]any{
		"spec": map[string]any{
			"rules": []any{
				map[string]any{},
				map[string]any{"backendRefs": []any{
					map[string]any{"name": "a", "port": int64(80), "weight": int64(10)},
					map[string]any{"name": "b", "namespace": "other", "group": "", "kind": "Service"},
				}},
			},
		},
	})
	require.Len(t, refs, 2)
	assert.Equal(t, "a", string(refs[0].Name))
	assert.Nil(t, refs[0].Namespace)
	require.NotNil(t, refs[1].Namespace)
	assert.Equal(t, "other", string(*refs[1].Namespace))

	assert.Empty(t, gatewayRouteBackendRefs(map[string]any{}))
}

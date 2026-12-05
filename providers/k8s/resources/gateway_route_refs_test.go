// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// Synthetic: parentRef defaults (group, kind, namespace), other kinds and
// repeats.
func TestRouteRefsGatewayKeys(t *testing.T) {
	group := func(s string) *gatewayv1.Group { g := gatewayv1.Group(s); return &g }
	kind := func(s string) *gatewayv1.Kind { k := gatewayv1.Kind(s); return &k }
	ns := func(s string) *gatewayv1.Namespace { n := gatewayv1.Namespace(s); return &n }
	refs := routeRefs{namespace: "team-a", parents: []gatewayv1.ParentReference{
		{Name: "edge"},
		{Name: "edge", SectionName: new(gatewayv1.SectionName("http"))},
		{Name: "shared", Namespace: ns("infra")},
		{Name: "explicit", Group: group(gatewayv1.GroupName), Kind: kind("Gateway")},
		{Name: "empty-group", Group: group("")},
		{Name: "proxy", Group: group("example.com"), Kind: kind("Proxy")},
		{Name: "service-parent", Group: group(""), Kind: kind("Service")},
		{Name: ""},
		{Name: "ls-shared", Kind: kind("ListenerSet")},
		{Name: "ls-edge", Kind: kind("ListenerSet"), Group: group(""), Namespace: ns("infra")},
		{Name: "ls-closed", Kind: kind("ListenerSet")},
		{Name: "ls-other-group", Kind: kind("ListenerSet"), Group: group("example.com")},
	}}
	// Synthetic: ListenerSets and the Gateway each one is attached to;
	// ls-closed's Gateway does not accept it.
	attached := map[string]string{"team-a/ls-shared": "infra/shared", "infra/ls-edge": "team-a/edge", "team-a/ls-other-group": "infra/other"}
	var asked []string
	resolve := func(namespace, name string) (string, bool, error) {
		asked = append(asked, namespace+"/"+name)
		key, ok := attached[namespace+"/"+name]
		return key, ok, nil
	}
	got, err := refs.gatewayKeys(resolve)
	require.NoError(t, err)
	assert.Equal(t, []string{"team-a/edge", "infra/shared", "team-a/explicit", "team-a/empty-group"}, got)
	assert.Equal(t, []string{"team-a/ls-shared", "infra/ls-edge", "team-a/ls-closed"}, asked)

	got, err = refs.gatewayKeys(nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"team-a/edge", "infra/shared", "team-a/explicit", "team-a/empty-group"}, got)

	got, err = routeRefs{}.gatewayKeys(resolve)
	require.NoError(t, err)
	assert.Equal(t, []string{}, got)

	lsOnly := routeRefs{namespace: "team-a", parents: []gatewayv1.ParentReference{{Name: "ls-shared", Kind: kind("ListenerSet")}}}
	got, err = lsOnly.gatewayKeys(resolve)
	require.NoError(t, err)
	assert.Equal(t, []string{"infra/shared"}, got)

	_, err = lsOnly.gatewayKeys(func(string, string) (string, bool, error) { return "", false, errors.New("forbidden") })
	assert.Error(t, err)
}

// Synthetic: backendRef defaults (core group, Service kind, namespace), other
// kinds, repeats, and Services in another namespace with and without a
// ReferenceGrant for the route's kind.
func TestRouteRefsServiceKeys(t *testing.T) {
	group := func(s string) *gatewayv1.Group { g := gatewayv1.Group(s); return &g }
	kind := func(s string) *gatewayv1.Kind { k := gatewayv1.Kind(s); return &k }
	ns := func(s string) *gatewayv1.Namespace { n := gatewayv1.Namespace(s); return &n }
	refs := routeRefs{kind: "HTTPRoute", namespace: "team-a", backends: []gatewayv1.BackendObjectReference{
		{Name: "web"},
		{Name: "web", Kind: kind("Service"), Group: group("")},
		{Name: "api", Namespace: ns("team-b")},
		{Name: "db", Namespace: ns("team-b")},
		{Name: "bucket", Group: group("example.com"), Kind: kind("Bucket")},
		{Name: "import", Group: group("multicluster.x-k8s.io"), Kind: kind("ServiceImport")},
	}}
	grant := &gatewayv1.ReferenceGrant{}
	grant.Namespace = "team-b"
	grant.Spec.From = []gatewayv1.ReferenceGrantFrom{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Namespace: "team-a"}}
	grant.Spec.To = []gatewayv1.ReferenceGrantTo{{Group: "", Kind: "Service", Name: refTo(gatewayv1.ObjectName("api"))}}
	grants := func() ([]*gatewayv1.ReferenceGrant, error) { return []*gatewayv1.ReferenceGrant{grant}, nil }

	got, err := refs.serviceKeys(grants)
	require.NoError(t, err)
	assert.Equal(t, []string{"team-a/web", "team-b/api"}, got)

	// Without grants only the route's own namespace counts.
	got, err = refs.serviceKeys(nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"team-a/web"}, got)

	// The grant names HTTPRoutes: a GRPCRoute with the same refs gets none of team-b.
	refs.kind = "GRPCRoute"
	got, err = refs.serviceKeys(grants)
	require.NoError(t, err)
	assert.Equal(t, []string{"team-a/web"}, got)

	_, err = refs.serviceKeys(func() ([]*gatewayv1.ReferenceGrant, error) { return nil, errors.New("forbidden") })
	assert.Error(t, err)
}

// Synthetic: an L4 route's references decode from its unstructured spec.
func TestUnstructuredRouteRefs(t *testing.T) {
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "tcp", "namespace": "team-a"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "edge"}},
			"rules": []any{
				map[string]any{"backendRefs": []any{map[string]any{"name": "db", "port": int64(5432), "weight": int64(1)}}},
			},
		},
	}}
	refs := unstructuredRouteRefs("TCPRoute", u)
	assert.Equal(t, "TCPRoute", refs.kind)
	assert.Equal(t, []string{"team-a/edge"}, mustGatewayKeys(t, refs))
	assert.Equal(t, []string{"team-a/db"}, mustServiceKeys(t, refs))

	assert.Empty(t, mustGatewayKeys(t, unstructuredRouteRefs("TCPRoute", nil)))
	noSpec := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": "x"}}}
	assert.Empty(t, mustServiceKeys(t, unstructuredRouteRefs("TCPRoute", noSpec)))
	badSpec := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"parentRefs": "not-a-list"}}}
	assert.Empty(t, mustGatewayKeys(t, unstructuredRouteRefs("TCPRoute", badSpec)))
}

func mustGatewayKeys(t *testing.T, refs routeRefs) []string {
	t.Helper()
	keys, err := refs.gatewayKeys(nil)
	require.NoError(t, err)
	return keys
}

func mustServiceKeys(t *testing.T, refs routeRefs) []string {
	t.Helper()
	keys, err := refs.serviceKeys(nil)
	require.NoError(t, err)
	return keys
}

func namespacedNames(t *testing.T, list *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, list.Error)
	out := []string{}
	for _, item := range list.Data {
		o := item.(K8sNamespacedObject)
		out = append(out, o.GetNamespace().Data+"/"+o.GetName().Data)
	}
	return out
}

// Synthetic: every route kind resolves its parentRefs and backendRefs against
// the scanned Gateways and Services; references to objects that are not there
// are omitted.
func TestRouteGatewaysAndBackendServices(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/gateway_route_refs.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	route := func(resource, name string) plugin.Resource {
		obj, err := NewResource(runtime, resource, map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("team-a"),
		})
		require.NoError(t, err)
		return obj
	}

	// team-b/api is granted to HTTPRoutes from team-a; team-b/db is not named
	// by the grant.
	hr := route("k8s.httproute", "web").(*mqlK8sHttproute)
	assert.Equal(t, []string{"team-a/edge", "infra/shared"}, namespacedNames(t, hr.GetGateways()))
	assert.Equal(t, []string{"team-a/web", "team-b/api"}, namespacedNames(t, hr.GetBackendServices()))

	gr := route("k8s.grpcroute", "grpc").(*mqlK8sGrpcroute)
	assert.Equal(t, []string{"infra/shared"}, namespacedNames(t, gr.GetGateways()))
	assert.Equal(t, []string{"team-a/web"}, namespacedNames(t, gr.GetBackendServices()))

	tls := route("k8s.tlsroute", "tls").(*mqlK8sTlsroute)
	assert.Equal(t, []string{"team-a/edge"}, namespacedNames(t, tls.GetGateways()))
	assert.Equal(t, []string{"team-a/web"}, namespacedNames(t, tls.GetBackendServices()))

	tcp := route("k8s.tcproute", "tcp").(*mqlK8sTcproute)
	assert.Equal(t, []string{"team-a/edge"}, namespacedNames(t, tcp.GetGateways()))
	assert.Equal(t, []string{"team-a/web"}, namespacedNames(t, tcp.GetBackendServices()))

	// The grant covers HTTPRoutes only, so the UDPRoute's ref to team-b/api
	// is refused.
	udp := route("k8s.udproute", "udp").(*mqlK8sUdproute)
	assert.Equal(t, []string{"infra/shared"}, namespacedNames(t, udp.GetGateways()))
	assert.Equal(t, []string{}, namespacedNames(t, udp.GetBackendServices()))
}

// Synthetic: a route attached through ListenerSets resolves to the Gateway of
// the one ListenerSet its Gateway accepts. The ListenerSet whose Gateway keeps
// the default allowedListeners (None), and one that does not exist, add no
// Gateway.
func TestRouteGatewaysThroughListenerSet(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/gateway_route_refs.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	obj, err := NewResource(runtime, "k8s.httproute", map[string]*llx.RawData{
		"name":      llx.StringData("via-listenerset"),
		"namespace": llx.StringData("team-a"),
	})
	require.NoError(t, err)
	hr := obj.(*mqlK8sHttproute)
	assert.Equal(t, []string{"infra/open"}, namespacedNames(t, hr.GetGateways()))
}

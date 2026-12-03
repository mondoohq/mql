// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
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
	}}
	assert.Equal(t, []string{"team-a/edge", "infra/shared", "team-a/explicit", "team-a/empty-group"}, refs.gatewayKeys())
	assert.Equal(t, []string{}, routeRefs{}.gatewayKeys())
}

// Synthetic: backendRef defaults (core group, Service kind, namespace), other
// kinds and repeats.
func TestRouteRefsServiceKeys(t *testing.T) {
	group := func(s string) *gatewayv1.Group { g := gatewayv1.Group(s); return &g }
	kind := func(s string) *gatewayv1.Kind { k := gatewayv1.Kind(s); return &k }
	ns := func(s string) *gatewayv1.Namespace { n := gatewayv1.Namespace(s); return &n }
	refs := routeRefs{namespace: "team-a", backends: []gatewayv1.BackendObjectReference{
		{Name: "web"},
		{Name: "web", Kind: kind("Service"), Group: group("")},
		{Name: "api", Namespace: ns("team-b")},
		{Name: "bucket", Group: group("example.com"), Kind: kind("Bucket")},
		{Name: "import", Group: group("multicluster.x-k8s.io"), Kind: kind("ServiceImport")},
	}}
	assert.Equal(t, []string{"team-a/web", "team-b/api"}, refs.serviceKeys())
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
	refs := unstructuredRouteRefs(u)
	assert.Equal(t, []string{"team-a/edge"}, refs.gatewayKeys())
	assert.Equal(t, []string{"team-a/db"}, refs.serviceKeys())

	assert.Empty(t, unstructuredRouteRefs(nil).gatewayKeys())
	noSpec := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": "x"}}}
	assert.Empty(t, unstructuredRouteRefs(noSpec).serviceKeys())
	badSpec := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"parentRefs": "not-a-list"}}}
	assert.Empty(t, unstructuredRouteRefs(badSpec).gatewayKeys())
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

	udp := route("k8s.udproute", "udp").(*mqlK8sUdproute)
	assert.Equal(t, []string{"infra/shared"}, namespacedNames(t, udp.GetGateways()))
	assert.Equal(t, []string{"team-b/api"}, namespacedNames(t, udp.GetBackendServices()))
}

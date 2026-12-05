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
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// All cases are synthetic (testdata/reverse_routes.yaml); no live cluster
// with a Gateway API controller was available.

func reverseRoutesRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	return manifestRuntime(t, manifest.WithManifestFile("testdata/reverse_routes.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
}

func namespacedResource(t *testing.T, runtime *plugin.Runtime, resource, namespace, name string) plugin.Resource {
	t.Helper()
	obj, err := NewResource(runtime, resource, map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData(namespace),
	})
	require.NoError(t, err)
	return obj
}

func clusterResource(t *testing.T, runtime *plugin.Runtime, resource, name string) plugin.Resource {
	t.Helper()
	obj, err := NewResource(runtime, resource, map[string]*llx.RawData{"name": llx.StringData(name)})
	require.NoError(t, err)
	return obj
}

func TestServiceReverseRoutes(t *testing.T) {
	runtime := reverseRoutesRuntime(t)

	web := namespacedResource(t, runtime, "k8s.service", "team-a", "web").(*mqlK8sService)
	// Synthetic: an Ingress names a Service through its defaultBackend and its
	// rules; a rule backend never leaves the Ingress's namespace.
	assert.Equal(t, []string{"team-a/default-backend", "team-a/rules", "team-a/annotated"}, namespacedNames(t, web.GetIngresses()))
	// Synthetic: a route sends traffic to the Service whether or not a Gateway
	// accepted it, as route.backendServices reports.
	assert.Equal(t, []string{"team-a/web", "team-a/rejected"}, namespacedNames(t, web.GetHttpRoutes()))
	assert.Equal(t, []string{}, namespacedNames(t, web.GetGrpcRoutes()))

	api := namespacedResource(t, runtime, "k8s.service", "team-b", "api").(*mqlK8sService)
	// Synthetic: team-a/rules names "api", which is team-a/api, not team-b/api.
	assert.Equal(t, []string{}, namespacedNames(t, api.GetIngresses()))
	// Synthetic: a cross-namespace HTTPRoute backendRef allowed by a
	// ReferenceGrant counts; the same grant does not cover GRPCRoutes.
	assert.Equal(t, []string{"team-a/web"}, namespacedNames(t, api.GetHttpRoutes()))
	assert.Equal(t, []string{}, namespacedNames(t, api.GetGrpcRoutes()))

	db := namespacedResource(t, runtime, "k8s.service", "team-c", "db").(*mqlK8sService)
	// Synthetic: a cross-namespace backendRef without a ReferenceGrant does
	// not count.
	assert.Equal(t, []string{}, namespacedNames(t, db.GetHttpRoutes()))
	// Synthetic: L4 routes in the Service's namespace, attached or not.
	assert.Equal(t, []string{"team-c/tls", "team-c/tls-other-host", "team-c/tls-rejected"}, namespacedNames(t, db.GetTlsRoutes()))
	assert.Equal(t, []string{"team-c/tcp"}, namespacedNames(t, db.GetTcpRoutes()))
	assert.Equal(t, []string{"team-c/udp"}, namespacedNames(t, db.GetUdpRoutes()))
}

func TestGatewayAttachedRoutes(t *testing.T) {
	runtime := reverseRoutesRuntime(t)

	edge := namespacedResource(t, runtime, "k8s.gateway", "infra", "edge").(*mqlK8sGateway)
	// Synthetic: team-a/rejected names the Gateway but its Accepted condition
	// is False.
	assert.Equal(t, []string{"team-a/web"}, namespacedNames(t, edge.GetHttpRoutes()))
	assert.Equal(t, []string{"team-a/grpc"}, namespacedNames(t, edge.GetGrpcRoutes()))
	// Synthetic: a TLSRoute whose hostname the TLS listener does not match,
	// and one whose status rejects it, are not attached.
	assert.Equal(t, []string{"team-c/tls"}, namespacedNames(t, edge.GetTlsRoutes()))
	// Synthetic: the sectionName selects the HTTP listener, which does not
	// admit TCPRoutes.
	assert.Equal(t, []string{}, namespacedNames(t, edge.GetTcpRoutes()))
	// Synthetic: the port selects the UDP listener.
	assert.Equal(t, []string{"team-c/udp"}, namespacedNames(t, edge.GetUdpRoutes()))

	private := namespacedResource(t, runtime, "k8s.gateway", "infra", "private").(*mqlK8sGateway)
	// Synthetic: the default allowedRoutes admit only the Gateway's own
	// namespace, so team-a/web names the Gateway but is not attached.
	assert.Equal(t, []string{}, namespacedNames(t, private.GetHttpRoutes()))
}

// Synthetic: two classes, each with one Gateway.
func TestGatewayClassGateways(t *testing.T) {
	runtime := reverseRoutesRuntime(t)

	public := clusterResource(t, runtime, "k8s.gatewayclass", "public").(*mqlK8sGatewayclass)
	assert.Equal(t, []string{"infra/edge"}, namespacedNames(t, public.GetGateways()))
	internal := clusterResource(t, runtime, "k8s.gatewayclass", "internal").(*mqlK8sGatewayclass)
	assert.Equal(t, []string{"infra/private"}, namespacedNames(t, internal.GetGateways()))
}

// Synthetic: only spec.ingressClassName counts; team-a/annotated names nginx
// through the kubernetes.io/ingress.class annotation.
func TestIngressClassIngresses(t *testing.T) {
	runtime := reverseRoutesRuntime(t)

	nginx := clusterResource(t, runtime, "k8s.ingressclass", "nginx").(*mqlK8sIngressclass)
	assert.Equal(t, []string{"team-a/default-backend"}, namespacedNames(t, nginx.GetIngresses()))
	traefik := clusterResource(t, runtime, "k8s.ingressclass", "traefik").(*mqlK8sIngressclass)
	assert.Equal(t, []string{"team-a/rules"}, namespacedNames(t, traefik.GetIngresses()))
	unused := clusterResource(t, runtime, "k8s.ingressclass", "unused").(*mqlK8sIngressclass)
	assert.Equal(t, []string{}, namespacedNames(t, unused.GetIngresses()))
}

// Synthetic: an L4 route decodes hostnames, parentRefs, backendRefs and the
// parents status; a spec or status of the wrong shape contributes nothing.
func TestGatewayRouteFromUnstructured(t *testing.T) {
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "tls", "namespace": "team-a"},
		"spec": map[string]any{
			"hostnames":  []any{"db.example.com"},
			"parentRefs": []any{map[string]any{"name": "edge"}},
			"rules": []any{
				map[string]any{"backendRefs": []any{map[string]any{"name": "db", "port": int64(5432)}}},
				map[string]any{"backendRefs": []any{map[string]any{"name": "cache", "port": int64(6379)}}},
			},
		},
		"status": map[string]any{
			"parents": []any{map[string]any{
				"parentRef":      map[string]any{"name": "edge"},
				"controllerName": "example.com/gateway-controller",
				"conditions":     []any{map[string]any{"type": "Accepted", "status": "True", "reason": "Accepted", "lastTransitionTime": "2026-01-01T00:00:00Z", "message": ""}},
			}},
		},
	}}
	r := gatewayRouteFromUnstructured("TLSRoute", u)
	assert.Equal(t, "TLSRoute", r.kind)
	assert.Equal(t, "team-a", r.namespace)
	assert.Equal(t, []gatewayv1.Hostname{"db.example.com"}, r.hostnames)
	require.Len(t, r.parentRefs, 1)
	assert.Equal(t, gatewayv1.ObjectName("edge"), r.parentRefs[0].Name)
	require.Len(t, r.backendRefs, 2)
	assert.Equal(t, gatewayv1.ObjectName("db"), r.backendRefs[0].Name)
	assert.Equal(t, gatewayv1.ObjectName("cache"), r.backendRefs[1].Name)
	accepted, observed := r.parentAccepted(r.parentRefs[0])
	assert.True(t, observed)
	assert.True(t, accepted)

	bad := gatewayRouteFromUnstructured("TCPRoute", &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "tcp", "namespace": "team-a"},
		"spec":     map[string]any{"parentRefs": "not-a-list"},
		"status":   map[string]any{"parents": "not-a-list"},
	}})
	assert.Equal(t, "team-a", bad.namespace)
	assert.Empty(t, bad.parentRefs)
	assert.Empty(t, bad.parents)

	assert.Equal(t, gatewayRoute{kind: "UDPRoute"}, gatewayRouteFromUnstructured("UDPRoute", nil))
}

// Synthetic: defaultBackend and rule backends, in that order; resource
// backends and rules without http name no Service.
func TestIngressServiceNames(t *testing.T) {
	svc := func(name string) networkingv1.IngressBackend {
		return networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: name}}
	}
	ing := &networkingv1.Ingress{Spec: networkingv1.IngressSpec{
		DefaultBackend: new(svc("fallback")),
		Rules: []networkingv1.IngressRule{
			{Host: "no-http.example.com"},
			{IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{Paths: []networkingv1.HTTPIngressPath{
				{Path: "/", Backend: svc("web")},
				{Path: "/static", Backend: networkingv1.IngressBackend{Resource: &corev1.TypedLocalObjectReference{Kind: "Bucket", Name: "assets"}}},
				{Path: "/api", Backend: svc("api")},
			}}}},
		},
	}}
	assert.Equal(t, []string{"fallback", "web", "api"}, ingressServiceNames(ing))
	assert.Equal(t, []string{}, ingressServiceNames(&networkingv1.Ingress{}))
	assert.Equal(t, []string{}, ingressServiceNames(nil))
}

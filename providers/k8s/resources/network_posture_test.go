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
	sharedres "go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// Network posture reads several optional kinds (Cilium, Calico, Gateway API
// routes). With structured errors one refused kind is left out rather than
// failing the derivation; a rejected credential still fails it.
func TestOptionalK8sResourcesWithStructuredErrors(t *testing.T) {
	setStructuredErrors(t, true)

	out, err := optionalK8sResources(stubRuntime(refusedPodList()), "ciliumnetworkpolicies.v2.cilium.io")
	require.NoError(t, err)
	assert.Empty(t, out)

	unauthenticated := sharedres.ClassifyListRefusal(apierrors.NewUnauthorized("expired"), sharedres.ApiResource{})
	_, err = optionalK8sResources(stubRuntime(unauthenticated), "ciliumnetworkpolicies.v2.cilium.io")
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
}

// A field that lists one kind has no partial answer: when the API server refuses
// every served version, the field is that refusal.
//
// Measured: k3s v1.37.4+k3s1 with structured errors, 2026-12-23. An account that
// may not list tcproutes got an empty k8s.tcpRoutes.
func TestOptionalKindVersionsRefusal(t *testing.T) {
	setStructuredErrors(t, true)

	_, err := optionalKindVersions(stubRuntime(refusedPodList()), scopedResources, tcpRouteResourceKinds...)
	assert.ErrorIs(t, err, llx.ErrForbidden)

	missing := errors.New(`could not find api kind "tcproutes.v1.gateway.networking.k8s.io"`)
	out, err := optionalKindVersions(stubRuntime(missing), scopedResources, tcpRouteResourceKinds...)
	require.NoError(t, err)
	assert.Empty(t, out)
}

// Synthetic: a Service manifest that leaves out the fields the API server fills
// in: type ClusterIP, protocol TCP, and a targetPort equal to the port.
func TestServiceNetworkExposureArgsManifestDefaults(t *testing.T) {
	svc := &corev1.Service{
		Name: "api", Namespace: "prod",
		Spec: corev1.ServiceSpec{
			ExternalIPs: []string{"10.1.2.3"},
			Ports: []corev1.ServicePort{
				{Port: 80},
				{Port: 443, TargetPort: intstr.FromString("https"), Protocol: corev1.ProtocolUDP},
			},
		},
	}
	args := serviceNetworkExposureArgs(svc, nil, false)
	require.Len(t, args, 1)
	assert.Equal(t, "internalOnly", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"TCP", "UDP"}, args[0]["protocols"].Value)
	ports := args[0]["ports"].Value.([]any)
	require.Len(t, ports, 2)
	assert.Equal(t, "80", ports[0].(map[string]any)["targetPort"])
	assert.Equal(t, "TCP", ports[0].(map[string]any)["protocol"])
	assert.Equal(t, "https", ports[1].(map[string]any)["targetPort"])
}

// optionalResourceUnavailable reads a refused list as "none here" only on the
// v13 path.
func TestOptionalResourceUnavailable(t *testing.T) {
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "gateways"}, "", errors.New("denied"))
	missing := errors.New(`could not find api kind "gateways.v1.gateway.networking.k8s.io"`)

	setStructuredErrors(t, false)
	assert.True(t, optionalResourceUnavailable(forbidden))
	assert.True(t, optionalResourceUnavailable(missing))

	setStructuredErrors(t, true)
	assert.False(t, optionalResourceUnavailable(forbidden))
	assert.False(t, optionalResourceUnavailable(refusedPodList()))
	assert.True(t, optionalResourceUnavailable(missing))
	assert.False(t, optionalResourceUnavailable(nil))
}

func TestServiceNetworkExposureArgsLoadBalancerPublic(t *testing.T) {
	svc := &corev1.Service{
		Name:      "web",
		Namespace: "prod",
		Annotations: map[string]string{
			"network.mondoo.com/classification": "internet-facing",
			"mondoo.com/owner":                  "team-edge",
		},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeLoadBalancer,
			LoadBalancerSourceRanges: []string{"0.0.0.0/0"},
			Ports: []corev1.ServicePort{{
				Name:       "https",
				Port:       443,
				TargetPort: intstr.FromString("https"),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{{IP: "8.8.8.8"}},
			},
		},
	}

	args := serviceNetworkExposureArgs(svc, nil, false)
	require.Len(t, args, 1)

	assert.Equal(t, "service:prod:web", args[0]["__id"].Value)
	assert.Equal(t, "Service:prod:web", args[0]["sourceRef"].Value)
	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "publicLoadBalancerAddress", args[0]["exposureReason"].Value)
	assert.Equal(t, "internet-facing", args[0]["metadataClassification"].Value)
	assert.Equal(t, "team-edge", args[0]["owner"].Value)
	assert.Equal(t, []any{"8.8.8.8"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"internet", "publicSourceRange"}, args[0]["networkClassifications"].Value)
	assert.Equal(t, []any{"TCP"}, args[0]["protocols"].Value)
	ports := args[0]["ports"].Value.([]any)
	require.Len(t, ports, 1)
	assert.Equal(t, int64(443), ports[0].(map[string]any)["port"])
	assert.Equal(t, "https", ports[0].(map[string]any)["targetPort"])
}

func TestServiceNetworkExposureArgsNodePortPublicNode(t *testing.T) {
	svc := &corev1.Service{
		Name: "api", Namespace: "prod",
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeNodePort,
			Ports: []corev1.ServicePort{{
				Port:     8080,
				NodePort: 30080,
				Protocol: corev1.ProtocolTCP,
			}},
		},
	}

	args := serviceNetworkExposureArgs(svc, []string{"1.2.3.4"}, false)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "nodePortPublicNode", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"1.2.3.4"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"internet"}, args[0]["networkClassifications"].Value)
}

func TestServiceNetworkExposureArgsNodePortPublicExternalIP(t *testing.T) {
	svc := &corev1.Service{
		Name: "api", Namespace: "prod",
		Spec: corev1.ServiceSpec{
			Type:        corev1.ServiceTypeNodePort,
			ExternalIPs: []string{"8.8.8.8"},
			Ports: []corev1.ServicePort{{
				Port:     8080,
				NodePort: 30080,
				Protocol: corev1.ProtocolTCP,
			}},
		},
	}

	args := serviceNetworkExposureArgs(svc, nil, false)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "nodePortPublicExternalIP", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"8.8.8.8"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"internet"}, args[0]["networkClassifications"].Value)
}

func TestAddressIsPublicNodeAddressRejectsPrivateExternalIP(t *testing.T) {
	assert.True(t, addressIsPublicNodeAddress("8.8.8.8"))
	assert.True(t, addressIsPublicNodeAddress("node-a.example.com"))
	assert.False(t, addressIsPublicNodeAddress("10.0.0.10"))
	assert.False(t, addressIsPublicNodeAddress("192.168.10.10"))
	assert.False(t, addressIsPublicNodeAddress("node-a.cluster.local"))
}

func TestServiceNetworkExposureArgsPrivateLoadBalancer(t *testing.T) {
	svc := &corev1.Service{
		Name: "db", Namespace: "prod",
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeLoadBalancer,
			Ports: []corev1.ServicePort{{
				Port:     5432,
				Protocol: corev1.ProtocolTCP,
			}},
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{{IP: "10.0.0.5"}},
			},
		},
	}

	args := serviceNetworkExposureArgs(svc, nil, false)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "privateLoadBalancerAddress", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"private"}, args[0]["networkClassifications"].Value)
}

func TestServiceNetworkExposureArgsRestrictedLoadBalancerSourceRange(t *testing.T) {
	svc := &corev1.Service{
		Name: "admin", Namespace: "prod",
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeLoadBalancer,
			LoadBalancerSourceRanges: []string{"10.0.0.0/8"},
			Ports: []corev1.ServicePort{{
				Port:     8443,
				Protocol: corev1.ProtocolTCP,
			}},
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{{IP: "8.8.8.8"}},
			},
		},
	}

	args := serviceNetworkExposureArgs(svc, nil, false)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "restrictedLoadBalancerSourceRange", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"internet", "restrictedSourceRange"}, args[0]["networkClassifications"].Value)
}

func TestIngressNetworkExposureArgsPublicHostname(t *testing.T) {
	ing := &networkingv1.Ingress{
		Name: "web", Namespace: "prod",
		Spec: networkingv1.IngressSpec{
			TLS: []networkingv1.IngressTLS{{Hosts: []string{"web.example.com"}}},
		},
		Status: networkingv1.IngressStatus{
			LoadBalancer: networkingv1.IngressLoadBalancerStatus{
				Ingress: []networkingv1.IngressLoadBalancerIngress{{Hostname: "lb.example.com"}},
			},
		},
	}

	args := ingressNetworkExposureArgs(ing)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "publicIngressAddress", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"lb.example.com", "web.example.com"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"HTTP", "HTTPS"}, args[0]["protocols"].Value)
}

func TestIngressNetworkExposureArgsConfiguredHostWithoutStatus(t *testing.T) {
	ing := &networkingv1.Ingress{
		Name: "web", Namespace: "prod",
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: "web.example.com"}},
		},
	}

	args := ingressNetworkExposureArgs(ing)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "publicIngressHostname", args[0]["exposureReason"].Value)
	assert.Equal(t, "medium", args[0]["confidence"].Value)
	assert.Equal(t, []any{"web.example.com"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"hostname"}, args[0]["networkClassifications"].Value)
}

func TestGatewayNetworkExposureArgs(t *testing.T) {
	hostname := gatewayv1.Hostname("gw.example.com")
	gw := &gatewayv1.Gateway{
		Name: "edge", Namespace: "prod",
		Spec: gatewayv1.GatewaySpec{
			Listeners: []gatewayv1.Listener{{
				Name:     "https",
				Port:     443,
				Protocol: gatewayv1.HTTPSProtocolType,
				Hostname: &hostname,
			}},
		},
		Status: gatewayv1.GatewayStatus{
			Addresses: []gatewayv1.GatewayStatusAddress{{Value: "8.8.4.4"}},
		},
	}

	args := gatewayNetworkExposureArgs(gw)
	require.Len(t, args, 1)

	assert.Equal(t, "Gateway:prod:edge", args[0]["sourceRef"].Value)
	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayPublicAddress", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"HTTPS"}, args[0]["protocols"].Value)
	ports := args[0]["ports"].Value.([]any)
	require.Len(t, ports, 1)
	assert.Equal(t, "https", ports[0].(map[string]any)["name"])
	assert.Equal(t, "gw.example.com", ports[0].(map[string]any)["hostname"])
}

func TestGatewayRouteNetworkExposureArgsHTTPRoutePublicHostname(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1", "HTTPRoute", "prod", "web", map[string]any{
		"hostnames": []any{"web.example.com"},
		"parentRefs": []any{map[string]any{
			"name":        "edge",
			"sectionName": "https",
			"port":        int64(443),
		}},
		"rules": []any{map[string]any{
			"backendRefs": []any{map[string]any{"name": "web", "port": int64(8080)}},
		}},
	})

	args := gatewayRouteNetworkExposureArgs(route, map[string]networkExposureContext{
		"Gateway:prod:edge": {addresses: []string{"8.8.8.8"}, classifications: []string{"internet"}, internetExposed: true},
	})
	require.Len(t, args, 1)

	assert.Equal(t, "httproute:prod:web", args[0]["__id"].Value)
	assert.Equal(t, "HTTPRoute", args[0]["sourceKind"].Value)
	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayRoutePublicHostname", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"8.8.8.8", "web.example.com"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"hostname", "internet"}, args[0]["networkClassifications"].Value)
	assert.Equal(t, []any{"HTTP"}, args[0]["protocols"].Value)
	assert.Equal(t, []any{"Gateway:prod:edge#section/https#port/443"}, args[0]["routes"].Value)
	ports := args[0]["ports"].Value.([]any)
	require.Len(t, ports, 2)
	assert.Equal(t, int64(443), ports[0].(map[string]any)["port"])
	assert.Equal(t, "parentRef", ports[0].(map[string]any)["source"])
	assert.Equal(t, int64(8080), ports[1].(map[string]any)["port"])
	assert.Equal(t, "backendRef", ports[1].(map[string]any)["source"])
}

func TestGatewayRouteNetworkExposureArgsPrivateParentWithPublicHostnameIsNotInternetExposed(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1", "HTTPRoute", "prod", "web", map[string]any{
		"hostnames":  []any{"web.example.com"},
		"parentRefs": []any{map[string]any{"name": "internal"}},
	})

	args := gatewayRouteNetworkExposureArgs(route, map[string]networkExposureContext{
		"Gateway:prod:internal": {addresses: []string{"10.0.0.10"}, classifications: []string{"private"}, internetExposed: false},
	})
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayRoutePrivateParent", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"10.0.0.10", "web.example.com"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"Gateway:prod:internal"}, args[0]["routes"].Value)
}

func TestGatewayRouteNetworkExposureArgsTCPRouteUsesPublicParent(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1alpha2", "TCPRoute", "prod", "tcp-api", map[string]any{
		"parentRefs": []any{map[string]any{"name": "edge"}},
	})

	args := gatewayRouteNetworkExposureArgs(route, map[string]networkExposureContext{
		"Gateway:prod:edge": {addresses: []string{"8.8.4.4"}, classifications: []string{"internet"}, internetExposed: true},
	})
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayRoutePublicParent", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"8.8.4.4"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"TCP"}, args[0]["protocols"].Value)
}

func TestGatewayRouteNetworkExposureArgsInternalTLSHostname(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1alpha2", "TLSRoute", "prod", "internal", map[string]any{
		"hostnames":  []any{"api.default.svc.cluster.local"},
		"parentRefs": []any{map[string]any{"name": "mesh"}},
	})

	args := gatewayRouteNetworkExposureArgs(route, nil)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayRouteInternalHostname", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"internalHostname"}, args[0]["networkClassifications"].Value)
	assert.Equal(t, []any{"TLS"}, args[0]["protocols"].Value)
}

func TestGatewayRouteNetworkExposureArgsGRPCRoute(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1", "GRPCRoute", "prod", "grpc", map[string]any{
		"hostnames":  []any{"grpc.example.com"},
		"parentRefs": []any{map[string]any{"name": "edge"}},
	})

	args := gatewayRouteNetworkExposureArgs(route, nil)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, []any{"GRPC"}, args[0]["protocols"].Value)
}

func TestGatewayRouteNetworkExposureArgsUDPRoute(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1alpha2", "UDPRoute", "prod", "dns", map[string]any{
		"parentRefs": []any{map[string]any{"name": "edge", "port": int64(53)}},
	})

	args := gatewayRouteNetworkExposureArgs(route, map[string]networkExposureContext{
		"Gateway:prod:edge#port/53": {addresses: []string{"8.8.4.4"}, classifications: []string{"internet"}, internetExposed: true},
		"Gateway:prod:edge":         {addresses: []string{"8.8.4.4"}, classifications: []string{"internet"}, internetExposed: true},
	})
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, []any{"UDP"}, args[0]["protocols"].Value)
}

func TestGatewayRouteNetworkExposureArgsNotAccepted(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1", "HTTPRoute", "prod", "web", map[string]any{
		"hostnames":  []any{"web.example.com"},
		"parentRefs": []any{map[string]any{"name": "edge"}},
	})
	route.Object["status"] = map[string]any{
		"parents": []any{map[string]any{
			"conditions": []any{map[string]any{"type": "Accepted", "status": "False"}},
		}},
	}

	args := gatewayRouteNetworkExposureArgs(route, map[string]networkExposureContext{
		"Gateway:prod:edge": {addresses: []string{"8.8.8.8"}, classifications: []string{"internet"}, internetExposed: true},
	})
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayRouteNotAccepted", args[0]["exposureReason"].Value)
	assert.Equal(t, "low", args[0]["confidence"].Value)
	assert.Equal(t, []any{"web.example.com"}, args[0]["addresses"].Value)
}

func TestGatewayRouteNetworkExposureArgsDetachedHostnameIsNotInternetExposed(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1", "HTTPRoute", "prod", "web", map[string]any{
		"hostnames": []any{"web.example.com"},
	})

	args := gatewayRouteNetworkExposureArgs(route, nil)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayRouteNoParentRef", args[0]["exposureReason"].Value)
	assert.Equal(t, "low", args[0]["confidence"].Value)
	assert.Equal(t, []any{"web.example.com"}, args[0]["addresses"].Value)
	assert.Empty(t, args[0]["routes"].Value)
}

func TestGatewayRouteNetworkExposureArgsUsesOnlyAcceptedParentAddresses(t *testing.T) {
	route := newUnstructured("gateway.networking.k8s.io/v1", "HTTPRoute", "prod", "web", map[string]any{
		"parentRefs": []any{
			map[string]any{"name": "public"},
			map[string]any{"name": "private"},
		},
	})
	route.Object["status"] = map[string]any{
		"parents": []any{
			map[string]any{
				"parentRef":  map[string]any{"name": "public"},
				"conditions": []any{map[string]any{"type": "Accepted", "status": "False"}},
			},
			map[string]any{
				"parentRef":  map[string]any{"name": "private"},
				"conditions": []any{map[string]any{"type": "Accepted", "status": "True"}},
			},
		},
	}

	args := gatewayRouteNetworkExposureArgs(route, map[string]networkExposureContext{
		"Gateway:prod:public":  {addresses: []string{"8.8.8.8"}, classifications: []string{"internet"}, internetExposed: true},
		"Gateway:prod:private": {addresses: []string{"10.0.0.1"}, classifications: []string{"private"}, internetExposed: false},
	})
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "gatewayRoutePrivateParent", args[0]["exposureReason"].Value)
	assert.Equal(t, []any{"10.0.0.1"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"Gateway:prod:private"}, args[0]["routes"].Value)
}

func TestNetworkPolicyCoverageArgsDoesNotTreatAllowAllEgressAsDefaultDeny(t *testing.T) {
	policy := &networkingv1.NetworkPolicy{
		Name: "allow-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
		},
	}

	args, err := networkPolicyCoverageArgs(policy)
	require.NoError(t, err)

	assert.Equal(t, "networkpolicy:prod:allow-egress", args["__id"].Value)
	assert.Equal(t, "NetworkPolicy:prod:allow-egress", args["policyRef"].Value)
	assert.Equal(t, true, args["defaultDenyIngress"].Value)
	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Equal(t, []any{"primary"}, args["interfaces"].Value)
	assert.Equal(t, []any{"NetworkPolicy:prod:allow-egress"}, args["nativeNetworkPolicies"].Value)
	assert.Equal(t, []any{
		"primary egress allows all traffic",
		"secondary interface coverage requires MultiNetworkPolicy or CNI-specific policy inventory",
	}, args["coverageGaps"].Value)
}

func TestNetworkPolicyCoverageArgsDefaultDenyEgress(t *testing.T) {
	policy := &networkingv1.NetworkPolicy{
		Name: "deny-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
		},
	}

	args, err := networkPolicyCoverageArgs(policy)
	require.NoError(t, err)

	assert.Equal(t, false, args["defaultDenyIngress"].Value)
	assert.Equal(t, true, args["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"primary ingress is not isolated by this policy",
		"secondary interface coverage requires MultiNetworkPolicy or CNI-specific policy inventory",
	}, args["coverageGaps"].Value)
}

func TestNetworkPolicyCoverageArgsIngressOnlyGap(t *testing.T) {
	policy := &networkingv1.NetworkPolicy{
		Name: "ingress-only", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}

	args, err := networkPolicyCoverageArgs(policy)
	require.NoError(t, err)

	assert.Equal(t, true, args["defaultDenyIngress"].Value)
	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"primary egress is not isolated by this policy",
		"secondary interface coverage requires MultiNetworkPolicy or CNI-specific policy inventory",
	}, args["coverageGaps"].Value)
}

func TestNetworkPolicyCoverageArgsAllowAllEgressExceptMetadataIsNotDefaultDeny(t *testing.T) {
	// Synthetic: the common "allow all egress except the cloud metadata
	// endpoint" policy; no cluster was read for this.
	policy := &networkingv1.NetworkPolicy{
		Name: "egress-except-metadata", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"169.254.169.254/32"}},
				}},
			}},
		},
	}

	args, err := networkPolicyCoverageArgs(policy)
	require.NoError(t, err)

	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Contains(t, args["coverageGaps"].Value, "primary egress allows all traffic")
}

func TestNetworkPolicyRulesAllowAll(t *testing.T) {
	// Synthetic: NetworkPolicy peer shapes; no cluster was read for these.
	ipBlock := func(cidr string, except ...string) networkingv1.NetworkPolicyPeer {
		return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr, Except: except}}
	}
	all := metav1.LabelSelector{}
	cases := []struct {
		name  string
		ports []networkingv1.NetworkPolicyPort
		peers []networkingv1.NetworkPolicyPeer
		want  bool
	}{
		{"no peers", nil, nil, true},
		{"0.0.0.0/0", nil, []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/0")}, true},
		{"::/0", nil, []networkingv1.NetworkPolicyPeer{ipBlock("::/0")}, true},
		{"0.0.0.0/0 except metadata", nil, []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/0", "169.254.169.254/32")}, true},
		{"v4 halves across peers", nil, []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/1"), ipBlock("128.0.0.0/1")}, true},
		{"excepts that empty v4 leave v6 admitted", nil, []networkingv1.NetworkPolicyPeer{
			ipBlock("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"), ipBlock("::/0"),
		}, true},
		{"excepts that empty the only family", nil, []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1")}, false},
		{"one v4 half", nil, []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/1")}, false},
		{"private range", nil, []networkingv1.NetworkPolicyPeer{ipBlock("10.0.0.0/8")}, false},
		{"every pod in every namespace is not every address", nil, []networkingv1.NetworkPolicyPeer{{PodSelector: &all, NamespaceSelector: &all}}, false},
		{"0.0.0.0/0 on one port", []networkingv1.NetworkPolicyPort{{}}, []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/0")}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, networkPolicyEgressAllowsAll([]networkingv1.NetworkPolicyEgressRule{{Ports: c.ports, To: c.peers}}), "egress")
			assert.Equal(t, c.want, networkPolicyIngressAllowsAll([]networkingv1.NetworkPolicyIngressRule{{Ports: c.ports, From: c.peers}}), "ingress")
		})
	}
}

func TestNetworkPolicyCoverageArgsFromPoliciesAggregatesSameSelector(t *testing.T) {
	selector := metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}
	ingressPolicy := &networkingv1.NetworkPolicy{
		Name: "deny-ingress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: selector,
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
			},
		},
	}
	egressPolicy := &networkingv1.NetworkPolicy{
		Name: "deny-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: selector,
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
		},
	}

	args, err := networkPolicyCoverageArgsFromPolicies([]any{
		&mqlK8sNetworkpolicy{obj: ingressPolicy},
		&mqlK8sNetworkpolicy{obj: egressPolicy},
	})
	require.NoError(t, err)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, true, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"NetworkPolicy:prod:deny-egress",
		"NetworkPolicy:prod:deny-ingress",
	}, args[0]["nativeNetworkPolicies"].Value)
	assert.Equal(t, []any{
		"secondary interface coverage requires MultiNetworkPolicy or CNI-specific policy inventory",
	}, args[0]["coverageGaps"].Value)
}

func TestNetworkPolicyCoverageArgsFromPoliciesFoldsBroaderDefaultDenyEgress(t *testing.T) {
	namespaceDefaultDeny := &networkingv1.NetworkPolicy{
		Name: "deny-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
		},
	}
	workloadIngress := &networkingv1.NetworkPolicy{
		Name: "api-ingress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
			},
		},
	}

	args, err := networkPolicyCoverageArgsFromPolicies([]any{
		&mqlK8sNetworkpolicy{obj: namespaceDefaultDeny},
		&mqlK8sNetworkpolicy{obj: workloadIngress},
	})
	require.NoError(t, err)
	require.Len(t, args, 2)

	apiCoverage := coverageArgsWithPolicyRef(t, args, "NetworkPolicy:prod:api-ingress,NetworkPolicy:prod:deny-egress")
	assert.Equal(t, true, apiCoverage["defaultDenyIngress"].Value)
	assert.Equal(t, true, apiCoverage["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"NetworkPolicy:prod:api-ingress",
		"NetworkPolicy:prod:deny-egress",
	}, apiCoverage["nativeNetworkPolicies"].Value)
	assert.Equal(t, []any{
		"secondary interface coverage requires MultiNetworkPolicy or CNI-specific policy inventory",
	}, apiCoverage["coverageGaps"].Value)
}

func TestNetworkPolicyCoverageArgsFromPoliciesDoesNotFoldPastMatchExpressions(t *testing.T) {
	// Synthetic: an egress default deny for app=api pods outside tier
	// frontend, next to an ingress policy for app=api,tier=frontend pods; no
	// cluster was read for this.
	scopedDefaultDeny := &networkingv1.NetworkPolicy{
		Name: "deny-egress-backend", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "api"},
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: "tier", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"frontend"}},
				},
			},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}
	frontendIngress := &networkingv1.NetworkPolicy{
		Name: "frontend-ingress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api", "tier": "frontend"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}

	args, err := networkPolicyCoverageArgsFromPolicies([]any{
		&mqlK8sNetworkpolicy{obj: scopedDefaultDeny},
		&mqlK8sNetworkpolicy{obj: frontendIngress},
	})
	require.NoError(t, err)

	frontend := coverageArgsWithPolicyRef(t, args, "NetworkPolicy:prod:frontend-ingress")
	assert.Equal(t, false, frontend["defaultDenyEgress"].Value)
	assert.Equal(t, []any{"NetworkPolicy:prod:frontend-ingress"}, frontend["nativeNetworkPolicies"].Value)
}

func TestNativeNetworkPolicySelectorCoversMatchExpressions(t *testing.T) {
	// Synthetic: label selector shapes; no cluster was read for these.
	expr := func(key, op string, values ...string) any {
		vals := []any{}
		for _, v := range values {
			vals = append(vals, v)
		}
		return map[string]any{"key": key, "operator": op, "values": vals}
	}
	sel := func(labels map[string]any, exprs ...any) map[string]any {
		out := map[string]any{}
		if labels != nil {
			out["matchLabels"] = labels
		}
		if len(exprs) > 0 {
			out["matchExpressions"] = exprs
		}
		return out
	}
	apiFrontend := sel(map[string]any{"app": "api", "tier": "frontend"})
	cases := []struct {
		name      string
		candidate map[string]any
		target    map[string]any
		want      bool
	}{
		{"matchLabels subset", sel(map[string]any{"app": "api"}), apiFrontend, true},
		{"NotIn excluding the target's value", sel(map[string]any{"app": "api"}, expr("tier", "NotIn", "frontend")), apiFrontend, false},
		{"NotIn of another value", sel(map[string]any{"app": "api"}, expr("tier", "NotIn", "backend")), apiFrontend, true},
		{"NotIn on a label the target leaves open", sel(nil, expr("env", "NotIn", "dev")), apiFrontend, false},
		{"In holding the target's value", sel(nil, expr("tier", "In", "frontend", "backend")), apiFrontend, true},
		{"In without the target's value", sel(nil, expr("tier", "In", "backend")), apiFrontend, false},
		{"Exists on a target label", sel(nil, expr("tier", "Exists")), apiFrontend, true},
		{"Exists on a label the target leaves open", sel(nil, expr("env", "Exists")), apiFrontend, false},
		{"DoesNotExist", sel(nil, expr("env", "DoesNotExist")), apiFrontend, false},
		{"same expression in the target, values reordered",
			sel(nil, expr("env", "In", "prod", "stage")),
			sel(map[string]any{"app": "api"}, expr("env", "In", "stage", "prod")), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, nativeNetworkPolicySelectorCovers(c.candidate, c.target))
		})
	}
}

func TestNetworkPolicyCoverageArgsFromPoliciesPreservesNarrowAllowAllEgress(t *testing.T) {
	namespaceDefaultDeny := &networkingv1.NetworkPolicy{
		Name: "deny-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
		},
	}
	workloadAllowAll := &networkingv1.NetworkPolicy{
		Name: "api-allow-all-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
			Egress: []networkingv1.NetworkPolicyEgressRule{{}},
		},
	}

	args, err := networkPolicyCoverageArgsFromPolicies([]any{
		&mqlK8sNetworkpolicy{obj: namespaceDefaultDeny},
		&mqlK8sNetworkpolicy{obj: workloadAllowAll},
	})
	require.NoError(t, err)
	require.Len(t, args, 2)

	apiCoverage := coverageArgsWithPolicyRef(t, args, "NetworkPolicy:prod:api-allow-all-egress")
	assert.Equal(t, false, apiCoverage["defaultDenyEgress"].Value)
	assert.Equal(t, []any{"NetworkPolicy:prod:api-allow-all-egress"}, apiCoverage["nativeNetworkPolicies"].Value)
	assert.Contains(t, apiCoverage["coverageGaps"].Value, "primary egress allows all traffic")
}

func TestPrimaryInterfaceCoverageArgsForPodCoveredByDefaultDenyPolicy(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}
	defaultDenyEgress := &networkingv1.NetworkPolicy{
		Name: "deny-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}
	policyCoverage, err := networkPolicyCoverageArgsFromPolicies([]any{
		&mqlK8sNetworkpolicy{obj: defaultDenyEgress},
	})
	require.NoError(t, err)

	args := primaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	assert.Equal(t, "primary-interface:prod:api-0", args["__id"].Value)
	assert.Equal(t, "Pod:prod:api-0", args["workloadRef"].Value)
	assert.Equal(t, []any{"primary"}, args["interfaces"].Value)
	assert.Equal(t, true, args["defaultDenyEgress"].Value)
	assert.Contains(t, args["nativeNetworkPolicies"].Value, "NetworkPolicy:prod:deny-egress")
}

func TestPrimaryInterfaceCoverageArgsForPodDoesNotHideAllowAllPolicy(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}
	namespaceDefaultDeny := &networkingv1.NetworkPolicy{
		Name: "deny-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}
	workloadAllowAll := &networkingv1.NetworkPolicy{
		Name: "api-allow-all-egress", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
		},
	}
	policyCoverage, err := networkPolicyCoverageArgsFromPolicies([]any{
		&mqlK8sNetworkpolicy{obj: namespaceDefaultDeny},
		&mqlK8sNetworkpolicy{obj: workloadAllowAll},
	})
	require.NoError(t, err)

	args := primaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"NetworkPolicy:prod:api-allow-all-egress",
		"NetworkPolicy:prod:deny-egress",
	}, args["nativeNetworkPolicies"].Value)
	assert.Contains(t, args["coverageGaps"].Value, "primary egress is not default-deny for pod prod/api-0")
}

func TestPrimaryInterfaceCoverageArgsForPodReportsUncoveredPod(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}

	args := primaryInterfaceCoverageArgsForPod(pod, nil)

	assert.Equal(t, "primary-interface:prod:api-0", args["__id"].Value)
	assert.Equal(t, false, args["defaultDenyIngress"].Value)
	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"primary egress is not default-deny for pod prod/api-0",
		"primary ingress is not default-deny for pod prod/api-0",
	}, args["coverageGaps"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesAdminNetworkPolicySubject(t *testing.T) {
	// Synthetic: subject in the policy.networking.k8s.io/v1alpha1 shape, where
	// pods holds a namespaceSelector and a podSelector; no cluster was read.
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy", "", "cluster-guardrails", map[string]any{
		"subject": map[string]any{
			"pods": map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "core"}},
				"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "api"}},
			},
		},
		"ingress": []any{map[string]any{"action": "Deny"}},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)

	args := primaryInterfaceCoverageArgsForPodWithNamespaceLabels(pod, policyCoverage, map[string]map[string]string{
		"prod": map[string]string{"team": "core"},
	})

	assert.Equal(t, []any{"AdminNetworkPolicy:cluster-guardrails"}, args["adminNetworkPolicies"].Value)
	assert.Equal(t, true, args["defaultDenyIngress"].Value)
	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Equal(t, true, args["adminDefaultDenyIngress"].Value)
	assert.Equal(t, false, args["adminDefaultDenyEgress"].Value)
	assert.NotContains(t, args["coverageGaps"].Value, "primary ingress is not default-deny for pod prod/api-0")
}

func TestPrimaryInterfaceCoverageArgsForPodRejectsMismatchedAdminNetworkPolicySubject(t *testing.T) {
	// Synthetic: subject in the policy.networking.k8s.io/v1alpha1 shape, where
	// pods holds a namespaceSelector and a podSelector; no cluster was read.
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy", "", "cluster-guardrails", map[string]any{
		"subject": map[string]any{
			"pods": map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "platform"}},
				"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "api"}},
			},
		},
		"ingress": []any{map[string]any{"action": "Deny"}},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)

	args := primaryInterfaceCoverageArgsForPodWithNamespaceLabels(pod, policyCoverage, map[string]map[string]string{
		"prod": map[string]string{"team": "core"},
	})

	assert.Empty(t, args["adminNetworkPolicies"].Value)
	assert.Equal(t, false, args["defaultDenyIngress"].Value)
	assert.Contains(t, args["coverageGaps"].Value, "primary ingress is not default-deny for pod prod/api-0")
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesBaselineAdminNetworkPolicySubject(t *testing.T) {
	// Synthetic: subject in the policy.networking.k8s.io/v1alpha1 shape, where
	// pods holds a namespaceSelector and a podSelector; no cluster was read.
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "BaselineAdminNetworkPolicy", "", "default", map[string]any{
		"subject": map[string]any{
			"pods": map[string]any{
				"namespaceSelector": map[string]any{},
				"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "api"}},
			},
		},
		"egress": []any{map[string]any{"action": "Deny"}},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)

	args := primaryInterfaceCoverageArgsForPodWithNamespaceLabels(pod, policyCoverage, nil)

	assert.Equal(t, []any{"BaselineAdminNetworkPolicy:default"}, args["adminNetworkPolicies"].Value)
	assert.Equal(t, true, args["defaultDenyEgress"].Value)
	assert.Equal(t, false, args["adminDefaultDenyIngress"].Value)
	assert.Equal(t, true, args["adminDefaultDenyEgress"].Value)
	assert.NotContains(t, args["coverageGaps"].Value, "primary egress is not default-deny for pod prod/api-0")
}

func TestPrimaryInterfaceCoverageArgsForPodAdminNetworkPolicyNextToNativeDefaultDeny(t *testing.T) {
	// Synthetic: a namespace-wide NetworkPolicy ingress default deny next to
	// a cluster-wide AdminNetworkPolicy or BaselineAdminNetworkPolicy whose
	// subject selects every namespace; no cluster was read.
	pod := &corev1.Pod{Name: "api-0", Namespace: "prod", Labels: map[string]string{"app": "api"}}
	nativeDeny, err := networkPolicyCoverageArgsFromPolicies([]any{&mqlK8sNetworkpolicy{obj: &networkingv1.NetworkPolicy{
		Name: "default-deny", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}}})
	require.NoError(t, err)

	adminPolicy := func(kind string, ingress ...any) *unstructured.Unstructured {
		return newUnstructured("policy.networking.k8s.io/v1alpha1", kind, "", "guardrail", map[string]any{
			"subject": map[string]any{"namespaces": map[string]any{}},
			"ingress": ingress,
		})
	}
	everyNamespace := []any{map[string]any{"namespaces": map[string]any{}}}
	monitoring := []any{map[string]any{"namespaces": map[string]any{
		"matchLabels": map[string]any{"kubernetes.io/metadata.name": "monitoring"},
	}}}
	const notDefaultDeny = "primary ingress is not default-deny for pod prod/api-0"

	cases := []struct {
		name         string
		native       bool
		policy       *unstructured.Unstructured
		wantDeny     bool
		wantAdmin    bool
		wantAllowGap bool
	}{
		{"admin network policy narrow allow", true,
			adminPolicy("AdminNetworkPolicy", map[string]any{"action": "Allow", "from": monitoring}),
			true, false, false},
		{"admin network policy catch-all pass", true,
			adminPolicy("AdminNetworkPolicy", map[string]any{"action": "Pass", "from": everyNamespace}),
			true, false, false},
		{"baseline admin network policy catch-all allow", true,
			adminPolicy("BaselineAdminNetworkPolicy", map[string]any{"action": "Allow", "from": everyNamespace}),
			true, false, false},
		{"admin network policy catch-all allow", true,
			adminPolicy("AdminNetworkPolicy", map[string]any{"action": "Allow", "from": everyNamespace}),
			false, false, true},
		{"admin network policy catch-all allow after a catch-all pass", true,
			adminPolicy("AdminNetworkPolicy",
				map[string]any{"action": "Pass", "from": everyNamespace},
				map[string]any{"action": "Allow", "from": everyNamespace}),
			true, false, false},
		{"admin network policy catch-all deny without native policy", false,
			adminPolicy("AdminNetworkPolicy", map[string]any{"action": "Deny"}),
			true, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			coverage := []map[string]*llx.RawData{}
			if c.native {
				coverage = append(coverage, nativeDeny...)
			}
			coverage = append(coverage, networkPolicyCoverageArgsFromUnstructured(c.policy)...)
			args := primaryInterfaceCoverageArgsForPod(pod, coverage)

			assert.Equal(t, []any{c.policy.GetKind() + ":guardrail"}, args["adminNetworkPolicies"].Value)
			assert.Equal(t, c.wantDeny, args["defaultDenyIngress"].Value)
			assert.Equal(t, c.wantAdmin, args["adminDefaultDenyIngress"].Value)
			if c.wantDeny {
				assert.NotContains(t, args["coverageGaps"].Value, notDefaultDeny)
			} else {
				assert.Contains(t, args["coverageGaps"].Value, notDefaultDeny)
			}
			policyGaps := networkPolicyCoverageArgsFromUnstructured(c.policy)[0]["coverageGaps"].Value
			if c.wantAllowGap {
				assert.Contains(t, policyGaps, "admin network policy ingress allows all traffic")
			} else {
				assert.NotContains(t, policyGaps, "admin network policy ingress allows all traffic")
			}
		})
	}
}

func TestAdminNetworkPolicyHasCatchAllAllowAction(t *testing.T) {
	// Synthetic: rule lists in the policy.networking.k8s.io/v1alpha1 egress
	// shape; no cluster was read.
	rule := func(action string, peers ...any) map[string]any {
		r := map[string]any{"action": action}
		if len(peers) > 0 {
			r["to"] = peers
		}
		return r
	}
	networksPeer := func(networks ...any) map[string]any { return map[string]any{"networks": networks} }
	everyNamespace := map[string]any{"namespaces": map[string]any{}}
	cases := []struct {
		name  string
		rules []any
		want  bool
	}{
		{"allow every namespace", []any{rule("Allow", everyNamespace)}, true},
		{"allow every pod", []any{rule("Allow", map[string]any{"pods": map[string]any{
			"namespaceSelector": map[string]any{}, "podSelector": map[string]any{},
		}})}, true},
		{"allow every address", []any{rule("Allow", networksPeer("0.0.0.0/0", "::/0"))}, true},
		{"allow labelled namespaces", []any{rule("Allow", map[string]any{"namespaces": map[string]any{
			"matchLabels": map[string]any{"team": "core"},
		}})}, false},
		{"allow private range", []any{rule("Allow", networksPeer("10.0.0.0/8"))}, false},
		{"allow every namespace on one port", []any{map[string]any{
			"action": "Allow", "to": []any{everyNamespace},
			"ports": []any{map[string]any{"portNumber": map[string]any{"port": int64(443), "protocol": "TCP"}}},
		}}, false},
		{"pass every namespace", []any{rule("Pass", everyNamespace)}, false},
		{"deny before allow", []any{rule("Deny"), rule("Allow", everyNamespace)}, false},
		{"pass before allow", []any{rule("Pass", everyNamespace), rule("Allow", everyNamespace)}, false},
		{"pass every namespace before allow every address", []any{
			rule("Pass", everyNamespace),
			rule("Allow", networksPeer("0.0.0.0/0", "::/0")),
		}, true},
		{"narrow deny before allow", []any{rule("Deny", networksPeer("10.0.0.0/8")), rule("Allow", everyNamespace)}, true},
		// Synthetic: an earlier Deny of every namespace decides only the
		// cluster's pods, not addresses outside the cluster.
		{"deny every namespace before allow of every IPv4 address", []any{
			rule("Deny", everyNamespace),
			rule("Allow", networksPeer("0.0.0.0/0")),
		}, true},
		{"deny every namespace before allow of every IPv6 address", []any{
			rule("Deny", everyNamespace),
			rule("Allow", networksPeer("::/0")),
		}, true},
		{"deny every namespace before allow of every node", []any{
			rule("Deny", everyNamespace),
			rule("Allow", map[string]any{"nodes": map[string]any{}}),
		}, true},
		{"deny every namespace before allow of every namespace", []any{
			rule("Deny", everyNamespace),
			rule("Allow", everyNamespace),
		}, false},
		{"deny every IPv4 address before allow of every IPv4 address", []any{
			rule("Deny", networksPeer("0.0.0.0/0")),
			rule("Allow", networksPeer("0.0.0.0/0")),
		}, false},
		{"allow of one family", []any{rule("Allow", networksPeer("0.0.0.0/0"))}, true},
		// Synthetic: ports in the portNumber and portRange shapes.
		{"allow every namespace on every TCP port", []any{map[string]any{
			"action": "Allow", "to": []any{everyNamespace},
			"ports": []any{map[string]any{"portRange": map[string]any{"start": int64(1), "end": int64(65535)}}},
		}}, true},
		{"allow every namespace on every UDP port in two ranges", []any{map[string]any{
			"action": "Allow", "to": []any{everyNamespace},
			"ports": []any{
				map[string]any{"portRange": map[string]any{"protocol": "UDP", "start": int64(1024), "end": int64(65535)}},
				map[string]any{"portRange": map[string]any{"protocol": "UDP", "start": int64(1), "end": int64(1023)}},
			},
		}}, true},
		{"allow every namespace on a partial port range", []any{map[string]any{
			"action": "Allow", "to": []any{everyNamespace},
			"ports": []any{map[string]any{"portRange": map[string]any{"start": int64(1), "end": int64(1023)}}},
		}}, false},
		{"allow every namespace on TCP and UDP halves", []any{map[string]any{
			"action": "Allow", "to": []any{everyNamespace},
			"ports": []any{
				map[string]any{"portRange": map[string]any{"protocol": "TCP", "start": int64(1), "end": int64(32767)}},
				map[string]any{"portRange": map[string]any{"protocol": "UDP", "start": int64(32768), "end": int64(65535)}},
			},
		}}, false},
		{"deny on every port does not shadow allow", []any{
			map[string]any{"action": "Deny", "ports": []any{map[string]any{"portRange": map[string]any{"start": int64(1), "end": int64(65535)}}}},
			rule("Allow", everyNamespace),
		}, true},
		// Synthetic: Kubernetes sets kubernetes.io/metadata.name on every
		// namespace.
		{"allow namespaces where the name label exists", []any{rule("Allow", map[string]any{"namespaces": map[string]any{
			"matchExpressions": []any{map[string]any{"key": "kubernetes.io/metadata.name", "operator": "Exists"}},
		}})}, true},
		{"allow pods of namespaces where the name label exists", []any{rule("Allow", map[string]any{"pods": map[string]any{
			"namespaceSelector": map[string]any{"matchExpressions": []any{map[string]any{"key": "kubernetes.io/metadata.name", "operator": "Exists"}}},
			"podSelector":       map[string]any{},
		}})}, true},
		// Synthetic: invalid input, the API requires namespaceSelector; a
		// missing one is read as every namespace.
		{"allow pods peer without namespaceSelector", []any{rule("Allow", map[string]any{"pods": map[string]any{
			"podSelector": map[string]any{},
		}})}, true},
		{"allow namespaces where another label exists", []any{rule("Allow", map[string]any{"namespaces": map[string]any{
			"matchExpressions": []any{map[string]any{"key": "team", "operator": "Exists"}},
		}})}, false},
		{"allow namespaces with the name label not in a list", []any{rule("Allow", map[string]any{"namespaces": map[string]any{
			"matchExpressions": []any{map[string]any{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": []any{"kube-system"}}},
		}})}, false},
		// Synthetic: networks of several Allow rules add up.
		{"allow IPv4 halves across rules", []any{
			rule("Allow", networksPeer("0.0.0.0/1")),
			rule("Allow", networksPeer("128.0.0.0/1")),
		}, true},
		{"allow IPv4 half then deny every IPv4 address", []any{
			rule("Allow", networksPeer("0.0.0.0/1")),
			rule("Deny", networksPeer("0.0.0.0/0")),
			rule("Allow", networksPeer("128.0.0.0/1")),
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, adminNetworkPolicyHasCatchAllAllowAction(c.rules, "to"))
		})
	}
}

func TestClassifyAddress(t *testing.T) {
	assert.Equal(t, "internet", classifyAddress("8.8.8.8"))
	assert.Equal(t, "private", classifyAddress("10.0.0.1"))
	assert.Equal(t, "internal", classifyAddress("100.64.0.1"))
	assert.Equal(t, "internal", classifyAddress("203.0.113.10"))
	assert.Equal(t, "internalHostname", classifyAddress("api.default.svc.cluster.local"))
	assert.Equal(t, "hostname", classifyAddress("api.example.com"))
	assert.Equal(t, []string{"publicSourceRange", "restrictedSourceRange"}, classifyCIDRs([]string{"0.0.0.0/0", "10.0.0.0/8"}))
	assert.Equal(t, []string{"publicSourceRange"}, classifyCIDRs([]string{"0.0.0.0/1", "::/1", "192.0.0.0/8"}))
}

func TestVRFRouteConfigurationEgressRouteInputs(t *testing.T) {
	settings := networkInventorySettings{publicCIDRs: stringSet([]string{"203.0.113.0/24"})}
	vrf := newUnstructured("network.t-caas.telekom.com/v1alpha1", "VRFRouteConfiguration", "", "m2m", map[string]any{
		"vrf":         "s-m2m",
		"routeTarget": "65000:42",
		"import": []any{
			map[string]any{"cidr": "10.102.0.0/24", "action": "permit"},
		},
		"export": []any{
			map[string]any{"cidr": "203.0.113.0/24", "action": "permit"},
		},
		"sbrPrefixes": []any{"10.250.2.0/30"},
	})

	inputs := egressRouteInputsFromUnstructured(vrf, settings)

	require.Len(t, inputs, 1)
	assert.Equal(t, "hbn-vrf:m2m", inputs[0].id)
	assert.Equal(t, "VRFRouteConfiguration:m2m", inputs[0].sourceRef)
	assert.Equal(t, "s-m2m", inputs[0].vrf)
	assert.Equal(t, "65000:42", inputs[0].network)
	assert.Equal(t, []string{"10.102.0.0/24", "10.250.2.0/30", "203.0.113.0/24"}, inputs[0].cidrs)
	assert.Equal(t, []string{"203.0.113.0/24"}, inputs[0].publicCidrs)
	assert.Equal(t, "publicEgress", inputs[0].classification)
	assert.Equal(t, "high", inputs[0].confidence)
}

func TestBGPPeeringEgressRouteInputs(t *testing.T) {
	peering := newUnstructured("network.t-caas.telekom.com/v1alpha1", "BGPPeering", "", "m2m-peer", map[string]any{
		"peeringVlan": map[string]any{"name": "uplink-42"},
		"import": []any{
			map[string]any{"cidr": "10.42.0.0/16"},
		},
	})

	inputs := egressRouteInputsFromUnstructured(peering, networkInventorySettings{})

	require.Len(t, inputs, 1)
	assert.Equal(t, "hbn-bgp:m2m-peer", inputs[0].id)
	assert.Equal(t, "uplink-42", inputs[0].network)
	assert.Equal(t, []string{"10.42.0.0/16"}, inputs[0].cidrs)
	assert.Equal(t, []string{"BGPPeering:m2m-peer"}, inputs[0].bgpPeerings)
	assert.Equal(t, "privateEgress", inputs[0].classification)
}

func TestNodeNetworkConfigEgressRouteInputs(t *testing.T) {
	nodeConfig := newUnstructured("network.t-caas.telekom.com/v1alpha1", "NodeNetworkConfig", "", "node-a", map[string]any{
		"fabricVRFs": map[string]any{
			"edge": map[string]any{
				"staticRoutes": []any{
					map[string]any{"prefix": "0.0.0.0/0"},
				},
				"policyRoutes": []any{
					map[string]any{"trafficMatch": map[string]any{"dstPrefix": "198.51.100.0/24", "srcPrefix": "10.0.0.0/24"}},
				},
				"bgpPeers": []any{
					map[string]any{"address": "192.0.2.10"},
				},
			},
		},
	})
	nodeConfig.Object["status"] = map[string]any{"configStatus": "provisioned"}

	inputs := egressRouteInputsFromUnstructured(nodeConfig, networkInventorySettings{})

	require.Len(t, inputs, 1)
	assert.Equal(t, "hbn-node:node-a:fabric:edge", inputs[0].id)
	assert.Equal(t, "edge", inputs[0].vrf)
	assert.Equal(t, []string{"0.0.0.0/0", "10.0.0.0/24", "198.51.100.0/24"}, inputs[0].cidrs)
	assert.Equal(t, []string{"0.0.0.0/0"}, inputs[0].publicCidrs)
	assert.Equal(t, []string{"NodeNetworkConfig:node-a"}, inputs[0].nodeStatuses)
	assert.Equal(t, []string{"192.0.2.10"}, inputs[0].bgpPeerings)
	assert.Equal(t, "high", inputs[0].confidence)
}

func TestNetworkConfigRevisionEgressRouteInputs(t *testing.T) {
	revision := newUnstructured("network.t-caas.telekom.com/v1alpha1", "NetworkConfigRevision", "", "rev-17", map[string]any{
		"vrf": []any{
			map[string]any{
				"name":        "edge",
				"vrf":         "s-edge",
				"routeTarget": "65000:17",
				"export": []any{
					map[string]any{"cidr": "0.0.0.0/0"},
				},
			},
		},
		"bgp": []any{
			map[string]any{
				"name":        "fabric",
				"peeringVlan": map[string]any{"name": "fabric-vlan"},
				"import": []any{
					map[string]any{"cidr": "10.0.0.0/8"},
				},
			},
		},
	})
	revision.Object["status"] = map[string]any{"isInvalid": true}

	inputs := egressRouteInputsFromUnstructured(revision, networkInventorySettings{})

	require.Len(t, inputs, 2)
	assert.Equal(t, "hbn-revision-vrf:rev-17:edge", inputs[0].id)
	assert.Equal(t, []string{"0.0.0.0/0"}, inputs[0].publicCidrs)
	assert.Equal(t, "low", inputs[0].confidence)
	assert.Equal(t, "hbn-revision-bgp:rev-17:fabric", inputs[1].id)
	assert.Equal(t, []string{"10.0.0.0/8"}, inputs[1].cidrs)
	assert.Equal(t, "low", inputs[1].confidence)
}

func TestCoilEgressNatInputs(t *testing.T) {
	egress := newUnstructured("coil.cybozu.com/v2", "Egress", "prod", "m2m-egress", map[string]any{
		"destinations": []any{"10.102.0.0/24", "2001:db8::/32"},
		"template": map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]any{
					"cni.projectcalico.org/ipv4pools": `["m2m-egress-v4"]`,
				},
			},
		},
	})

	routes := egressRouteInputsFromUnstructured(egress, networkInventorySettings{})
	nats := egressNatInputsFromUnstructured(egress, networkInventorySettings{})

	require.Len(t, routes, 1)
	assert.True(t, routes[0].nat)
	assert.Equal(t, "coil-egress:prod:m2m-egress", routes[0].id)
	require.Len(t, nats, 1)
	assert.Empty(t, routes[0].owner)
	assert.Empty(t, routes[0].metadataClassification)
	assert.Empty(t, nats[0].owner)
	assert.Empty(t, nats[0].metadataClassification)
	assert.Equal(t, []string{"10.102.0.0/24", "2001:db8::/32"}, nats[0].cidrs)
	assert.Equal(t, []string{"m2m-egress-v4"}, nats[0].addresses)
}

func TestCalicoIPPoolEgressNatInputs(t *testing.T) {
	// Synthetic: one natOutgoing IPPool as listed through crd.projectcalico.org/v1
	// and again through projectcalico.org/v3, plus a pool without NAT; spec
	// fields from Calico's ippools CRD.
	pool := func(apiVersion, name string, nat bool) *unstructured.Unstructured {
		return newUnstructured(apiVersion, "IPPool", "", name, map[string]any{
			"cidr":        "192.168.0.0/16",
			"natOutgoing": nat,
		})
	}
	inputs := []egressNatInput{}
	for _, u := range []*unstructured.Unstructured{
		pool("crd.projectcalico.org/v1", "default-ipv4-ippool", true),
		pool("projectcalico.org/v3", "default-ipv4-ippool", true),
		pool("crd.projectcalico.org/v1", "no-nat", false),
	} {
		inputs = append(inputs, egressNatInputsFromUnstructured(u, networkInventorySettings{})...)
	}

	nats := uniqueEgressNatInputs(inputs)

	require.Len(t, nats, 1)
	assert.Equal(t, "calico-ippool:default-ipv4-ippool", nats[0].id)
	assert.Equal(t, []string{"192.168.0.0/16"}, nats[0].cidrs)
}

func TestOptionalEgressNatKindsUseServedCalicoGroups(t *testing.T) {
	// The crd.projectcalico.org CRDs serve only v1; v3 belongs to the
	// projectcalico.org group (Calico API server or its v3 CRDs).
	assert.Contains(t, optionalEgressNatKinds, "ippools.v1.crd.projectcalico.org")
	assert.Contains(t, optionalEgressNatKinds, "ippools.v3.projectcalico.org")
	assert.NotContains(t, optionalEgressNatKinds, "ippools.v3.crd.projectcalico.org")
}

func TestHBNNetworkExposureArgsPublicInbound(t *testing.T) {
	inbound := newUnstructured("network.t-caas.telekom.com/v1alpha1", "Inbound", "prod", "public-api", map[string]any{
		"publicIP":   "8.8.8.8",
		"ports":      []any{int64(443)},
		"protocol":   "TCP",
		"vrfRef":     "internet",
		"networkRef": "edge",
		"backend":    "Service:prod:api",
	})

	args := hbnNetworkExposureArgs(inbound)

	require.Len(t, args, 1)
	assert.Equal(t, "hbn-inbound:prod:public-api", args[0]["__id"].Value)
	assert.Equal(t, "hbnInboundPublicDestination", args[0]["exposureReason"].Value)
	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, []any{"8.8.8.8"}, args[0]["addresses"].Value)
	assert.Equal(t, []any{"internet"}, args[0]["networkClassifications"].Value)
	assert.Equal(t, "internet", args[0]["vrf"].Value)
	assert.Equal(t, "edge", args[0]["network"].Value)
	assert.Equal(t, []any{"Service:prod:api", "edge"}, args[0]["routes"].Value)
	ports := args[0]["ports"].Value.([]any)
	require.Len(t, ports, 1)
	assert.Equal(t, int64(443), ports[0].(map[string]any)["port"])
}

func TestHBNStableEgressRouteInputsOutbound(t *testing.T) {
	outbound := newUnstructured("network.t-caas.telekom.com/v1alpha1", "Outbound", "prod", "internet", map[string]any{
		"vrfRef":       "s-edge",
		"networkRef":   "edge",
		"destinations": []any{"0.0.0.0/0", "10.0.0.0/8"},
		"natPool":      "198.51.100.10",
		"bgpPeers":     []any{"192.0.2.10"},
	})
	outbound.SetAnnotations(map[string]string{
		"mondoo.com/owner": "platform-network",
	})
	outbound.SetLabels(map[string]string{
		"network.mondoo.com/classification": "approved-egress",
	})

	inputs := hbnStableEgressRouteInputs(outbound, networkInventorySettings{})
	nats := hbnStableEgressNatInputs(outbound, networkInventorySettings{})

	require.Len(t, inputs, 1)
	assert.Equal(t, "hbn-outbound:prod:internet", inputs[0].id)
	assert.Equal(t, "s-edge", inputs[0].vrf)
	assert.Equal(t, "edge", inputs[0].network)
	assert.Equal(t, []string{"0.0.0.0/0", "10.0.0.0/8"}, inputs[0].cidrs)
	assert.Equal(t, []string{"0.0.0.0/0"}, inputs[0].publicCidrs)
	assert.True(t, inputs[0].nat)
	assert.Equal(t, []string{"192.0.2.10"}, inputs[0].bgpPeerings)
	assert.Equal(t, "approved-egress", inputs[0].metadataClassification)
	assert.Equal(t, "platform-network", inputs[0].owner)
	require.Len(t, nats, 1)
	assert.Equal(t, "hbn-nat-outbound:prod:internet", nats[0].id)
	assert.Equal(t, "platform-network", nats[0].owner)
	assert.Equal(t, "approved-egress", nats[0].metadataClassification)
	assert.Equal(t, "s-edge", nats[0].vrf)
	assert.Equal(t, "edge", nats[0].network)
	assert.Equal(t, []string{"198.51.100.10"}, nats[0].addresses)
	assert.Equal(t, []string{"0.0.0.0/0", "10.0.0.0/8"}, nats[0].cidrs)
	assert.Equal(t, []string{"0.0.0.0/0"}, nats[0].publicCidrs)
}

func TestMultiNetworkPolicyCoverageArgs(t *testing.T) {
	policy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "allow-db", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress", "Egress"},
		"ingress":     []any{map[string]any{}},
		"egress":      []any{map[string]any{}},
	})
	policy.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, "multinetworkpolicy:prod:allow-db", args[0]["__id"].Value)
	assert.Equal(t, "MultiNetworkPolicy:prod:allow-db", args[0]["policyRef"].Value)
	assert.Equal(t, []any{"prod/macvlan1", "secondary"}, args[0]["interfaces"].Value)
	assert.Equal(t, []any{"MultiNetworkPolicy:prod:allow-db"}, args[0]["multiNetworkPolicies"].Value)
	assert.Equal(t, false, args[0]["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, false, args[0]["secondaryInterfaceEgressCovered"].Value)
	assert.Equal(t, false, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"secondary egress allows all traffic",
		"secondary ingress allows all traffic",
	}, args[0]["coverageGaps"].Value)
}

func TestMultiNetworkPolicyCoverageArgsDefaultDenyWhenDirectionHasNoAllowAllRules(t *testing.T) {
	policy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "deny-db", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress", "Egress"},
	})
	policy.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, true, args[0]["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, true, args[0]["secondaryInterfaceEgressCovered"].Value)
	assert.Empty(t, args[0]["coverageGaps"].Value)
}

func TestMultiNetworkPolicyCoverageArgsAllowAllIPBlockIsNotCovered(t *testing.T) {
	// Synthetic: a MultiNetworkPolicy egress rule to 0.0.0.0/0 except the
	// metadata endpoint; no cluster was read for this.
	policy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "egress-except-metadata", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Egress"},
		"egress": []any{map[string]any{
			"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": "0.0.0.0/0", "except": []any{"169.254.169.254/32"}}}},
		}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["secondaryInterfaceEgressCovered"].Value)
	assert.Contains(t, args[0]["coverageGaps"].Value, "secondary egress allows all traffic")
}

func TestSecondaryInterfaceCoverageArgsForPodUncoveredStringAnnotation(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
		Annotations: map[string]string{
			multusNetworksAnnotation: "macvlan1@net1, other/net2",
		},
	}

	args := secondaryInterfaceCoverageArgsForPod(pod, nil)

	require.Len(t, args, 2)
	macvlanCoverage := coverageArgsWithInterface(t, args, "prod/macvlan1")
	assert.Contains(t, macvlanCoverage["__id"].Value, "secondary-interface:prod:api-0:")
	assert.Equal(t, "Pod:prod:api-0", macvlanCoverage["workloadRef"].Value)
	assert.Equal(t, "prod", macvlanCoverage["namespace"].Value)
	assert.Equal(t, []any{"macvlan1", "net1", "prod/macvlan1", "secondary"}, macvlanCoverage["interfaces"].Value)
	assert.Equal(t, false, macvlanCoverage["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, false, macvlanCoverage["secondaryInterfaceEgressCovered"].Value)
	assert.Equal(t, []any{
		"secondary egress is not covered for network attachment prod/macvlan1",
		"secondary ingress is not covered for network attachment prod/macvlan1",
	}, macvlanCoverage["coverageGaps"].Value)
	assert.Equal(t, []any{"net2", "other/net2", "secondary"}, coverageArgsWithInterface(t, args, "other/net2")["interfaces"].Value)
}

func TestSecondaryInterfaceCoverageArgsForPodCoveredByMatchingMultiNetworkPolicy(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "db-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "db"},
		Annotations: map[string]string{
			multusNetworksAnnotation: `[{"name":"macvlan1","namespace":"prod","interface":"net1"}]`,
		},
	}
	policy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "allow-db", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress", "Egress"},
	})
	policy.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)

	args := secondaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	require.Len(t, args, 1)
	assert.Equal(t, "MultiNetworkPolicy:prod:allow-db", args[0]["policyRef"].Value)
	assert.Equal(t, []any{"MultiNetworkPolicy:prod:allow-db"}, args[0]["multiNetworkPolicies"].Value)
	assert.Equal(t, true, args[0]["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, true, args[0]["secondaryInterfaceEgressCovered"].Value)
	assert.Empty(t, args[0]["coverageGaps"].Value)
}

func TestSecondaryInterfaceCoverageArgsForPodCombinesSplitMultiNetworkPolicies(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "db-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "db"},
		Annotations: map[string]string{
			multusNetworksAnnotation: "prod/macvlan1",
		},
	}
	ingressPolicy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "allow-db-ingress", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress"},
	})
	ingressPolicy.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})
	egressPolicy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "allow-db-egress", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Egress"},
	})
	egressPolicy.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})
	policyCoverage := append(networkPolicyCoverageArgsFromUnstructured(ingressPolicy), networkPolicyCoverageArgsFromUnstructured(egressPolicy)...)

	args := secondaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	require.Len(t, args, 1)
	assert.Equal(t, true, args[0]["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, true, args[0]["secondaryInterfaceEgressCovered"].Value)
	assert.Empty(t, args[0]["coverageGaps"].Value)
	assert.Equal(t, []any{
		"MultiNetworkPolicy:prod:allow-db-egress",
		"MultiNetworkPolicy:prod:allow-db-ingress",
	}, args[0]["multiNetworkPolicies"].Value)
}

func TestSecondaryInterfaceCoverageArgsForPodDoesNotHideAllowAllPolicy(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "db-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "db"},
		Annotations: map[string]string{
			multusNetworksAnnotation: "prod/macvlan1",
		},
	}
	defaultDeny := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "deny-db", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress", "Egress"},
	})
	defaultDeny.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})
	allowAll := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "allow-db", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress", "Egress"},
		"ingress":     []any{map[string]any{}},
		"egress":      []any{map[string]any{}},
	})
	allowAll.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})
	policyCoverage := append(networkPolicyCoverageArgsFromUnstructured(defaultDeny), networkPolicyCoverageArgsFromUnstructured(allowAll)...)

	args := secondaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, false, args[0]["secondaryInterfaceEgressCovered"].Value)
	assert.Equal(t, []any{
		"MultiNetworkPolicy:prod:allow-db",
		"MultiNetworkPolicy:prod:deny-db",
	}, args[0]["multiNetworkPolicies"].Value)
	assert.Contains(t, args[0]["coverageGaps"].Value, "secondary ingress is not covered for network attachment prod/macvlan1")
	assert.Contains(t, args[0]["coverageGaps"].Value, "secondary egress is not covered for network attachment prod/macvlan1")
}

func TestSecondaryInterfaceCoverageArgsForPodDoesNotMatchPolicyForSameNameDifferentNamespace(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "db-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "db"},
		Annotations: map[string]string{
			multusNetworksAnnotation: "prod/macvlan1",
		},
	}
	policy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "allow-db", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress", "Egress"},
		"ingress":     []any{map[string]any{}},
		"egress":      []any{map[string]any{}},
	})
	policy.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "other/macvlan1"})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)

	args := secondaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	require.Len(t, args, 1)
	assert.Empty(t, args[0]["policyRef"].Value)
	assert.Equal(t, false, args[0]["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, false, args[0]["secondaryInterfaceEgressCovered"].Value)
}

func TestSecondaryInterfaceCoverageArgsForPodSelectorMismatchRemainsUncovered(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
		Annotations: map[string]string{
			multusNetworksAnnotation: "prod/macvlan1",
		},
	}
	policy := newUnstructured("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", "prod", "allow-db", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		"policyTypes": []any{"Ingress", "Egress"},
		"ingress":     []any{map[string]any{}},
		"egress":      []any{map[string]any{}},
	})
	policy.SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/policy-for": "prod/macvlan1"})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)

	args := secondaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	require.Len(t, args, 1)
	assert.Empty(t, args[0]["policyRef"].Value)
	assert.Equal(t, false, args[0]["secondaryInterfaceIngressCovered"].Value)
	assert.Equal(t, false, args[0]["secondaryInterfaceEgressCovered"].Value)
}

func TestSelectorMatchesPodLabelsRejectsNonLabelSelectorMaps(t *testing.T) {
	podLabels := map[string]string{"app": "api"}

	assert.True(t, selectorMatchesPodLabels(map[string]any{}, podLabels))
	assert.True(t, selectorMatchesPodLabels(map[string]any{"matchLabels": map[string]any{"app": "api"}}, podLabels))
	assert.False(t, selectorMatchesPodLabels(map[string]any{"subject": map[string]any{"namespaces": map[string]any{}}}, podLabels))
	assert.False(t, selectorMatchesPodLabels(map[string]any{"selector": "app == 'api'"}, podLabels))
}

func TestCalicoSelectorMatchesLabels(t *testing.T) {
	values := map[string]string{
		"app":                         "api",
		"tier":                        "frontend",
		"team":                        "core",
		"projectcalico.org/namespace": "prod",
	}

	assert.True(t, calicoSelectorMatchesLabels("all()", values))
	assert.True(t, calicoSelectorMatchesLabels("app == 'api'", values))
	assert.True(t, calicoSelectorMatchesLabels(`app == "api" && tier in {"frontend","edge"} && has(team)`, values))
	assert.True(t, calicoSelectorMatchesLabels("projectcalico.org/namespace == 'prod'", values))
	assert.True(t, calicoSelectorMatchesLabels("app != 'worker' && tier not in {'batch'}", values))
	assert.False(t, calicoSelectorMatchesLabels("global()", values))
	assert.False(t, calicoSelectorMatchesLabels("app == 'worker'", values))
	assert.False(t, calicoSelectorMatchesLabels("has(missing)", values))

	// Disjunction (||): true when any branch matches, false when none do.
	assert.True(t, calicoSelectorMatchesLabels("app == 'worker' || tier == 'frontend'", values))
	assert.False(t, calicoSelectorMatchesLabels("app == 'worker' || tier == 'batch'", values))

	// Negation, including !has().
	assert.True(t, calicoSelectorMatchesLabels("!(app == 'worker')", values))
	assert.False(t, calicoSelectorMatchesLabels("!(app == 'api')", values))
	assert.True(t, calicoSelectorMatchesLabels("!has(missing)", values))
	assert.False(t, calicoSelectorMatchesLabels("!has(app)", values))

	// Precedence: && binds tighter than ||, so this is (worker && frontend) || core.
	assert.True(t, calicoSelectorMatchesLabels("app == 'worker' && tier == 'frontend' || team == 'core'", values))
	assert.False(t, calicoSelectorMatchesLabels("app == 'worker' && (tier == 'frontend' || team == 'core')", values))

	// Parenthesized disjunction is not split at the top level by &&.
	assert.True(t, calicoSelectorMatchesLabels("(app == 'api' || app == 'web') && has(team)", values))
	assert.False(t, calicoSelectorMatchesLabels("(app == 'worker' || app == 'web') && has(team)", values))
}

func TestSelectorMatchLabelsPreservesEmptyValues(t *testing.T) {
	// A matchLabels value of "" is a real constraint (label must equal ""), not
	// an absent label; it must survive into the comparison set.
	got := selectorMatchLabels(map[string]any{
		"matchLabels": map[string]any{"role": "", "tier": "frontend"},
	})
	assert.Equal(t, map[string]string{"role": "", "tier": "frontend"}, got)

	// An empty-value selector covers a target that sets the same label to "".
	candidate := map[string]any{"matchLabels": map[string]any{"role": ""}}
	target := map[string]any{"matchLabels": map[string]any{"role": "", "tier": "frontend"}}
	assert.True(t, nativeNetworkPolicySelectorCovers(candidate, target))
	// ...but not one that sets it to a different value.
	mismatch := map[string]any{"matchLabels": map[string]any{"role": "admin"}}
	assert.False(t, nativeNetworkPolicySelectorCovers(candidate, mismatch))
}

func TestSecondaryInterfaceAttachmentsFromNetworkStatusIgnoreDefaultInterface(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Annotations: map[string]string{
			multusNetworkStatusAnnotation: `[
					{"name":"kindnet","interface":"eth0","default":true},
					{"name":"prod/macvlan1","interface":"net1","ips":["10.10.0.10"]}
				]`,
		},
	}

	attachments := secondaryInterfaceAttachments(pod)

	require.Len(t, attachments, 1)
	assert.Equal(t, "prod/macvlan1", attachments[0].network)
	assert.Equal(t, "macvlan1", attachments[0].name)
	assert.Equal(t, "net1", attachments[0].interfaceName)
}

func TestSecondaryInterfaceAttachmentsDedupeSelectionAnnotationAndNetworkStatus(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Annotations: map[string]string{
			multusNetworksAnnotation: "prod/macvlan1",
			multusNetworkStatusAnnotation: `[
					{"name":"prod/macvlan1","interface":"net1","ips":["10.10.0.10"]}
				]`,
		},
	}

	attachments := secondaryInterfaceAttachments(pod)

	require.Len(t, attachments, 1)
	assert.Equal(t, "prod/macvlan1", attachments[0].network)
	assert.Equal(t, "macvlan1", attachments[0].name)
	assert.Equal(t, "net1", attachments[0].interfaceName)
}

func TestAdminNetworkPolicyCoverageArgs(t *testing.T) {
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy", "", "cluster-guardrails", map[string]any{
		"subject": map[string]any{
			"namespaces": map[string]any{"matchLabels": map[string]any{"team": "core"}},
		},
		"ingress": []any{map[string]any{"action": "Deny"}},
		"egress":  []any{map[string]any{"action": "Allow"}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, "adminnetworkpolicy:cluster-guardrails", args[0]["__id"].Value)
	assert.Equal(t, "AdminNetworkPolicy:cluster-guardrails", args[0]["policyRef"].Value)
	assert.Equal(t, []any{"AdminNetworkPolicy:cluster-guardrails"}, args[0]["adminNetworkPolicies"].Value)
	assert.Equal(t, true, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, true, args[0]["adminDefaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["adminDefaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"admin network policy egress allows all traffic",
		"admin network policy egress does not define catch-all deny traffic",
	}, args[0]["coverageGaps"].Value)
}

func TestAdminNetworkPolicyCoverageArgsScopedDenyIsNotDefaultDeny(t *testing.T) {
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy", "", "scoped-guardrail", map[string]any{
		"subject": map[string]any{"namespaces": map[string]any{}},
		"ingress": []any{map[string]any{
			"action": "Deny",
			"from":   []any{map[string]any{"namespaces": map[string]any{"matchLabels": map[string]any{"team": "core"}}}},
		}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["adminDefaultDenyIngress"].Value)
	assert.Equal(t, []any{
		"admin network policy egress was not observed",
		"admin network policy ingress does not define catch-all deny traffic",
	}, args[0]["coverageGaps"].Value)
}

func TestAdminNetworkPolicyCoverageArgsAllowBeforeDenyIsNotDefaultDeny(t *testing.T) {
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy", "", "ordered-guardrail", map[string]any{
		"subject": map[string]any{"namespaces": map[string]any{}},
		"ingress": []any{
			map[string]any{"action": "Allow"},
			map[string]any{"action": "Deny"},
		},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["adminDefaultDenyIngress"].Value)
	assert.Equal(t, []any{
		"admin network policy egress was not observed",
		"admin network policy ingress allows all traffic",
		"admin network policy ingress does not define catch-all deny traffic",
	}, args[0]["coverageGaps"].Value)
}

func TestBaselineAdminNetworkPolicyCoverageArgsCatchAllAllowDoesNotAllowAll(t *testing.T) {
	// Synthetic: a BaselineAdminNetworkPolicy is evaluated after
	// NetworkPolicy, so its catch-all Allow is not reported as allowing all.
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "BaselineAdminNetworkPolicy", "", "default", map[string]any{
		"subject": map[string]any{"namespaces": map[string]any{}},
		"ingress": []any{map[string]any{"action": "Allow", "from": []any{map[string]any{"namespaces": map[string]any{}}}}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, []any{
		"admin network policy egress was not observed",
		"admin network policy ingress does not define catch-all deny traffic",
	}, args[0]["coverageGaps"].Value)
}

func TestBaselineAdminNetworkPolicyCoverageArgsMissingEgress(t *testing.T) {
	policy := newUnstructured("policy.networking.k8s.io/v1alpha1", "BaselineAdminNetworkPolicy", "", "default", map[string]any{
		"subject": map[string]any{"pods": map[string]any{
			"namespaceSelector": map[string]any{},
			"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "api"}},
		}},
		"ingress": []any{map[string]any{"action": "Deny"}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, "baselineadminnetworkpolicy:default", args[0]["__id"].Value)
	assert.Equal(t, []any{"BaselineAdminNetworkPolicy:default"}, args[0]["adminNetworkPolicies"].Value)
	assert.Equal(t, true, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, true, args[0]["adminDefaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["adminDefaultDenyEgress"].Value)
	assert.Equal(t, []any{"admin network policy egress was not observed"}, args[0]["coverageGaps"].Value)
}

func TestCalicoNetworkPolicyCoverageArgs(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "allow-api", map[string]any{
		"selector":               "app == 'api'",
		"namespaceSelector":      "team == 'core'",
		"serviceAccountSelector": "sa == 'api'",
		"ingress":                []any{map[string]any{}},
		"egress":                 []any{map[string]any{}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, []any{"NetworkPolicy:prod:allow-api"}, args[0]["calicoPolicies"].Value)
	assert.Equal(t, []any{"primary"}, args[0]["interfaces"].Value)
	assert.Equal(t, map[string]any{
		"namespaceSelector":      "team == 'core'",
		"selector":               "app == 'api'",
		"serviceAccountSelector": "sa == 'api'",
	}, args[0]["podSelector"].Value)
	assert.Equal(t, false, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"calico egress default-deny was not observed",
		"calico ingress default-deny was not observed",
	}, args[0]["coverageGaps"].Value)
}

func TestCalicoEmptyTypedPolicyIsDefaultDeny(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "default-deny", map[string]any{
		"selector": "all()",
		"types":    []any{"Ingress", "Egress"},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, true, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, true, args[0]["defaultDenyEgress"].Value)
	assert.Empty(t, args[0]["coverageGaps"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesCalicoAllSelector(t *testing.T) {
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}
	policy := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "default-deny", map[string]any{
		"selector": "all()",
		"types":    []any{"Ingress", "Egress"},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)

	args := primaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	assert.Equal(t, []any{"NetworkPolicy:prod:default-deny"}, args["calicoPolicies"].Value)
	assert.Equal(t, true, args["defaultDenyIngress"].Value)
	assert.Equal(t, true, args["defaultDenyEgress"].Value)
	assert.NotContains(t, args["coverageGaps"].Value, "primary ingress is not default-deny for pod prod/api-0")
	assert.NotContains(t, args["coverageGaps"].Value, "primary egress is not default-deny for pod prod/api-0")
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesCalicoSelectorToMatchingPodOnly(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "api-default-deny", map[string]any{
		"selector": "app == 'api' && tier in {'frontend','edge'} && has(team)",
		"types":    []any{"Ingress", "Egress"},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)
	matchingPod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api", "tier": "frontend", "team": "core"},
	}
	otherPod := &corev1.Pod{
		Name:      "worker-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "worker", "tier": "frontend", "team": "core"},
	}

	matchingArgs := primaryInterfaceCoverageArgsForPod(matchingPod, policyCoverage)
	otherArgs := primaryInterfaceCoverageArgsForPod(otherPod, policyCoverage)

	assert.Equal(t, []any{"NetworkPolicy:prod:api-default-deny"}, matchingArgs["calicoPolicies"].Value)
	assert.Equal(t, true, matchingArgs["defaultDenyIngress"].Value)
	assert.Equal(t, true, matchingArgs["defaultDenyEgress"].Value)
	assert.Empty(t, otherArgs["calicoPolicies"].Value)
	assert.Equal(t, false, otherArgs["defaultDenyIngress"].Value)
	assert.Equal(t, false, otherArgs["defaultDenyEgress"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesCalicoUnaryPrecedence(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "api-without-team-default-deny", map[string]any{
		"selector": "!has(team) && app == 'api'",
		"types":    []any{"Ingress", "Egress"},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)
	matchingPod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}
	teamPod := &corev1.Pod{
		Name:      "api-1",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api", "team": "core"},
	}

	matchingArgs := primaryInterfaceCoverageArgsForPod(matchingPod, policyCoverage)
	teamArgs := primaryInterfaceCoverageArgsForPod(teamPod, policyCoverage)

	assert.Equal(t, []any{"NetworkPolicy:prod:api-without-team-default-deny"}, matchingArgs["calicoPolicies"].Value)
	assert.Equal(t, true, matchingArgs["defaultDenyIngress"].Value)
	assert.Equal(t, true, matchingArgs["defaultDenyEgress"].Value)
	assert.Empty(t, teamArgs["calicoPolicies"].Value)
	assert.Equal(t, false, teamArgs["defaultDenyIngress"].Value)
	assert.Equal(t, false, teamArgs["defaultDenyEgress"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesCalicoNamespaceSelector(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "core-default-deny", map[string]any{
		"selector":          "app == 'api'",
		"namespaceSelector": "team == 'core'",
		"types":             []any{"Ingress", "Egress"},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}

	coreArgs := primaryInterfaceCoverageArgsForPodWithNamespaceLabels(pod, policyCoverage, map[string]map[string]string{
		"prod": map[string]string{"team": "core"},
	})
	platformArgs := primaryInterfaceCoverageArgsForPodWithNamespaceLabels(pod, policyCoverage, map[string]map[string]string{
		"prod": map[string]string{"team": "platform"},
	})

	assert.Equal(t, []any{"GlobalNetworkPolicy:core-default-deny"}, coreArgs["calicoPolicies"].Value)
	assert.Equal(t, true, coreArgs["defaultDenyIngress"].Value)
	assert.Equal(t, true, coreArgs["defaultDenyEgress"].Value)
	assert.Empty(t, platformArgs["calicoPolicies"].Value)
	assert.Equal(t, false, platformArgs["defaultDenyIngress"].Value)
	assert.Equal(t, false, platformArgs["defaultDenyEgress"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesCalicoServiceAccountSelector(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "api-serviceaccount-default-deny", map[string]any{
		"selector":               "all()",
		"serviceAccountSelector": "role == 'api'",
		"types":                  []any{"Ingress", "Egress"},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)
	apiPod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
		Spec:      corev1.PodSpec{ServiceAccountName: "api"},
	}
	workerPod := &corev1.Pod{
		Name:      "worker-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "worker"},
		Spec:      corev1.PodSpec{ServiceAccountName: "worker"},
	}
	serviceAccountLabels := serviceAccountLabelsByPodKey([]any{
		&mqlK8sServiceaccount{obj: &corev1.ServiceAccount{
			Name: "api", Namespace: "prod", Labels: map[string]string{"role": "api"},
		}},
		&mqlK8sServiceaccount{obj: &corev1.ServiceAccount{
			Name: "worker", Namespace: "prod", Labels: map[string]string{"role": "worker"},
		}},
	})

	apiArgs := primaryInterfaceCoverageArgsForPodWithSelectorContext(apiPod, policyCoverage, nil, serviceAccountLabels)
	workerArgs := primaryInterfaceCoverageArgsForPodWithSelectorContext(workerPod, policyCoverage, nil, serviceAccountLabels)
	missingLabelsArgs := primaryInterfaceCoverageArgsForPodWithSelectorContext(apiPod, policyCoverage, nil, nil)

	assert.Equal(t, []any{"NetworkPolicy:prod:api-serviceaccount-default-deny"}, apiArgs["calicoPolicies"].Value)
	assert.Equal(t, true, apiArgs["defaultDenyIngress"].Value)
	assert.Equal(t, true, apiArgs["defaultDenyEgress"].Value)
	assert.Empty(t, workerArgs["calicoPolicies"].Value)
	assert.Equal(t, false, workerArgs["defaultDenyIngress"].Value)
	assert.Equal(t, false, workerArgs["defaultDenyEgress"].Value)
	assert.Empty(t, missingLabelsArgs["calicoPolicies"].Value)
	assert.Equal(t, false, missingLabelsArgs["defaultDenyIngress"].Value)
	assert.Equal(t, false, missingLabelsArgs["defaultDenyEgress"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodKeepsDefaultDenyWithScopedCalicoPolicy(t *testing.T) {
	defaultDeny := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "default-deny", map[string]any{
		"selector": "all()",
		"types":    []any{"Egress"},
	})
	scopedDeny := newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "deny-public-egress", map[string]any{
		"selector": "app == 'api'",
		"egress": []any{map[string]any{
			"action":      "Deny",
			"destination": map[string]any{"nets": []any{"203.0.113.0/24"}},
		}},
	})
	policyCoverage := append(networkPolicyCoverageArgsFromUnstructured(defaultDeny), networkPolicyCoverageArgsFromUnstructured(scopedDeny)...)
	pod := &corev1.Pod{
		Name:      "api-0",
		Namespace: "prod",
		Labels:    map[string]string{"app": "api"},
	}

	args := primaryInterfaceCoverageArgsForPod(pod, policyCoverage)

	assert.Equal(t, []any{
		"NetworkPolicy:prod:default-deny",
		"NetworkPolicy:prod:deny-public-egress",
	}, args["calicoPolicies"].Value)
	assert.Equal(t, true, args["defaultDenyEgress"].Value)
	assert.NotContains(t, args["coverageGaps"].Value, "primary egress is not default-deny for pod prod/api-0")
}

func TestCalicoGlobalNetworkPolicyCoverageArgs(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "deny-public-egress", map[string]any{
		"selector": "projectcalico.org/namespace == 'prod'",
		"egress":   []any{map[string]any{"action": "Deny"}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, "globalnetworkpolicy::deny-public-egress", args[0]["__id"].Value)
	assert.Equal(t, []any{"GlobalNetworkPolicy:deny-public-egress"}, args[0]["calicoPolicies"].Value)
	assert.Equal(t, true, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{"calico ingress policy was not observed"}, args[0]["coverageGaps"].Value)
}

func TestCalicoScopedDenyIsNotDefaultDeny(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "deny-api-egress", map[string]any{
		"selector": "projectcalico.org/namespace == 'prod'",
		"egress": []any{map[string]any{
			"action":      "Deny",
			"destination": map[string]any{"nets": []any{"203.0.113.0/24"}},
		}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"calico egress default-deny was not observed",
		"calico ingress policy was not observed",
	}, args[0]["coverageGaps"].Value)
}

func TestCalicoCatchAllAllowBeforeDenyIsNotDefaultDeny(t *testing.T) {
	policy := newUnstructured("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "ordered-egress", map[string]any{
		"selector": "projectcalico.org/namespace == 'prod'",
		"egress": []any{
			map[string]any{"action": "Allow"},
			map[string]any{"action": "Deny"},
		},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"calico egress allows all traffic",
		"calico ingress policy was not observed",
	}, args[0]["coverageGaps"].Value)
}

func TestCiliumNetworkPolicyCoverageArgs(t *testing.T) {
	// Synthetic: an empty ingress rule admits no peer and only puts the
	// endpoint into ingress default deny, as in Cilium's
	// examples/policies/l3/egress-default-deny.
	policy := newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "allow-web", map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
		"ingress":          []any{map[string]any{}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, []any{"CiliumNetworkPolicy:prod:allow-web"}, args[0]["ciliumPolicies"].Value)
	assert.Equal(t, map[string]any{"matchLabels": map[string]any{"app": "web"}}, args[0]["podSelector"].Value)
	assert.Equal(t, true, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"cilium egress policy was not observed",
	}, args[0]["coverageGaps"].Value)
}

func TestCiliumAllowRuleAllowsAll(t *testing.T) {
	// Synthetic: Cilium allow rule shapes; no cluster was read for these.
	cases := []struct {
		name string
		rule map[string]any
		want bool
	}{
		{"empty rule admits nothing", map[string]any{}, false},
		{"entity all", map[string]any{"toEntities": []any{"all"}}, true},
		{"entity world", map[string]any{"toEntities": []any{"world"}}, true},
		{"entity cluster", map[string]any{"toEntities": []any{"cluster"}}, false},
		{"every endpoint", map[string]any{"toEndpoints": []any{map[string]any{}}}, false},
		{"entity all on one port", map[string]any{
			"toEntities": []any{"all"},
			"toPorts":    []any{map[string]any{"ports": []any{map[string]any{"port": "443"}}}},
		}, false},
		{"ingress field read for egress", map[string]any{"fromEntities": []any{"all"}}, false},
		{"CIDR 0.0.0.0/0", map[string]any{"toCIDR": []any{"0.0.0.0/0"}}, true},
		{"CIDR ::/0", map[string]any{"toCIDR": []any{"::/0"}}, true},
		{"CIDR private range", map[string]any{"toCIDR": []any{"10.0.0.0/8"}}, false},
		{"CIDRs that together hold every IPv4 address", map[string]any{"toCIDR": []any{"0.0.0.0/1", "128.0.0.0/1"}}, true},
		{"CIDRSet without except", map[string]any{"toCIDRSet": []any{map[string]any{"cidr": "0.0.0.0/0"}}}, true},
		{"CIDRSet except one address", map[string]any{"toCIDRSet": []any{map[string]any{
			"cidr": "0.0.0.0/0", "except": []any{"169.254.169.254/32"},
		}}}, true},
		{"CIDRSet whose except empties it", map[string]any{"toCIDRSet": []any{map[string]any{
			"cidr": "0.0.0.0/0", "except": []any{"0.0.0.0/1", "128.0.0.0/1"},
		}}}, false},
		{"except of one CIDRSet does not empty another", map[string]any{"toCIDRSet": []any{
			map[string]any{"cidr": "0.0.0.0/0", "except": []any{"0.0.0.0/0"}},
			map[string]any{"cidr": "::/0"},
		}}, true},
		{"CIDRSet naming a CIDR group", map[string]any{"toCIDRSet": []any{map[string]any{"cidrGroupRef": "all"}}}, false},
		{"CIDR 0.0.0.0/0 on one port", map[string]any{
			"toCIDR":  []any{"0.0.0.0/0"},
			"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": "443"}}}},
		}, false},
		{"ingress CIDR read for egress", map[string]any{"fromCIDR": []any{"0.0.0.0/0"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, ciliumAllowRuleAllowsAll(c.rule, "egress"))
		})
	}
}

func TestPrimaryInterfaceCoverageArgsForPodCNIAllowAllCancelsNativeDefaultDeny(t *testing.T) {
	// Synthetic: a namespace-wide native default deny next to a Calico or
	// Cilium policy for the same pod; allows from all engines add up.
	pod := &corev1.Pod{Name: "api-0", Namespace: "prod", Labels: map[string]string{"app": "api"}}
	nativeDeny, err := networkPolicyCoverageArgsFromPolicies([]any{&mqlK8sNetworkpolicy{obj: &networkingv1.NetworkPolicy{
		Name: "default-deny", Namespace: "prod",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}}})
	require.NoError(t, err)

	cases := []struct {
		name            string
		policy          *unstructured.Unstructured
		wantDenyIngress bool
		wantDenyEgress  bool
	}{
		{"cilium egress to all", newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "allow-all-egress", map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
			"egress":           []any{map[string]any{"toEntities": []any{"all"}}},
		}), true, false},
		{"cilium ingress from world", newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "allow-world", map[string]any{
			"endpointSelector": map[string]any{},
			"ingress":          []any{map[string]any{"fromEntities": []any{"world"}}},
		}), false, true},
		{"cilium empty rule", newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "deny-egress", map[string]any{
			"endpointSelector": map[string]any{},
			"egress":           []any{map[string]any{}},
		}), true, true},
		{"cilium allow all overridden by catch-all deny", newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "deny-wins", map[string]any{
			"endpointSelector": map[string]any{},
			"egress":           []any{map[string]any{"toEntities": []any{"all"}}},
			"egressDeny":       []any{map[string]any{}},
		}), true, true},
		{"calico allow all", newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "allow-all", map[string]any{
			"selector": "app == 'api'",
			"types":    []any{"Ingress"},
			"ingress":  []any{map[string]any{"action": "Allow"}},
		}), false, true},
		{"calico scoped allow", newUnstructured("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "allow-db", map[string]any{
			"selector": "app == 'api'",
			"egress": []any{map[string]any{
				"action":      "Allow",
				"destination": map[string]any{"selector": "app == 'db'"},
			}},
		}), true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			coverage := append(append([]map[string]*llx.RawData{}, nativeDeny...), networkPolicyCoverageArgsFromUnstructured(c.policy)...)
			args := primaryInterfaceCoverageArgsForPod(pod, coverage)
			assert.Equal(t, c.wantDenyIngress, args["defaultDenyIngress"].Value, "ingress")
			assert.Equal(t, c.wantDenyEgress, args["defaultDenyEgress"].Value, "egress")
		})
	}
}

func TestPrimaryInterfaceCoverageArgsForPodSkipsCiliumHostPolicies(t *testing.T) {
	// Synthetic: a Cilium host policy (nodeSelector, as in Cilium's host
	// firewall examples) next to an endpoint policy; no cluster was read.
	pod := &corev1.Pod{Name: "api-0", Namespace: "prod", Labels: map[string]string{"app": "api"}}
	hostPolicy := newUnstructured("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "host-default-deny", map[string]any{
		"nodeSelector": map[string]any{},
		"ingress":      []any{map[string]any{}},
		"egress":       []any{map[string]any{}},
	})
	hostArgs := networkPolicyCoverageArgsFromUnstructured(hostPolicy)
	require.Len(t, hostArgs, 1)
	assert.Equal(t, []any{"host"}, hostArgs[0]["interfaces"].Value)

	args := primaryInterfaceCoverageArgsForPod(pod, hostArgs)
	assert.Equal(t, false, args["defaultDenyIngress"].Value)
	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Equal(t, []any{}, args["ciliumPolicies"].Value)

	endpointPolicy := newUnstructured("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "endpoint-default-deny", map[string]any{
		"endpointSelector": map[string]any{},
		"ingress":          []any{map[string]any{}},
	})
	args = primaryInterfaceCoverageArgsForPod(pod, append(hostArgs, networkPolicyCoverageArgsFromUnstructured(endpointPolicy)...))
	assert.Equal(t, true, args["defaultDenyIngress"].Value)
	assert.Equal(t, false, args["defaultDenyEgress"].Value)
	assert.Equal(t, []any{"CiliumClusterwideNetworkPolicy:endpoint-default-deny"}, args["ciliumPolicies"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodAppliesCiliumNamespaceKeys(t *testing.T) {
	// Synthetic: the "every namespace except kube-system" default deny from
	// Cilium's documentation; no cluster was read.
	policy := newUnstructured("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "default-deny", map[string]any{
		"endpointSelector": map[string]any{"matchExpressions": []any{map[string]any{
			"key": "k8s:io.kubernetes.pod.namespace", "operator": "NotIn", "values": []any{"kube-system"},
		}}},
		"ingress": []any{map[string]any{}},
		"egress":  []any{map[string]any{}},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)
	appPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "default", Labels: map[string]string{"app": "web"}}}
	systemPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "coredns-0", Namespace: "kube-system", Labels: map[string]string{"k8s-app": "kube-dns"}}}

	appArgs := primaryInterfaceCoverageArgsForPod(appPod, policyCoverage)
	assert.Equal(t, true, appArgs["defaultDenyIngress"].Value)
	assert.Equal(t, true, appArgs["defaultDenyEgress"].Value)
	assert.Equal(t, []any{"CiliumClusterwideNetworkPolicy:default-deny"}, appArgs["ciliumPolicies"].Value)

	systemArgs := primaryInterfaceCoverageArgsForPod(systemPod, policyCoverage)
	assert.Equal(t, false, systemArgs["defaultDenyIngress"].Value)
	assert.Equal(t, false, systemArgs["defaultDenyEgress"].Value)
	assert.Equal(t, []any{}, systemArgs["ciliumPolicies"].Value)
}

func TestPrimaryInterfaceCoverageArgsForPodKeepsCiliumNetworkPolicyInItsNamespace(t *testing.T) {
	// Synthetic: a namespaced policy whose selector names another namespace
	// still applies only to its own; Cilium adds its namespace to the selector.
	policy := newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "deny", map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": "dev"}},
		"ingress":          []any{map[string]any{}},
	})
	policyCoverage := networkPolicyCoverageArgsFromUnstructured(policy)
	for _, namespace := range []string{"prod", "dev"} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-0", Namespace: namespace}}
		args := primaryInterfaceCoverageArgsForPod(pod, policyCoverage)
		assert.Equal(t, false, args["defaultDenyIngress"].Value, namespace)
	}
}

func TestCiliumSelectorMatchesPod(t *testing.T) {
	// Synthetic: selector keys in the forms Cilium's policy documentation
	// uses; no cluster was read.
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-0", Namespace: "prod", Labels: map[string]string{
			"app": "api",
			// Cilium drops pod labels under io.cilium.k8s, so a pod can't
			// claim another namespace's labels.
			"io.cilium.k8s.namespace.labels.team": "platform",
		}},
		Spec: corev1.PodSpec{ServiceAccountName: "api"},
	}
	namespaceLabels := map[string]string{"team": "core"}
	ml := func(key, value string) map[string]any {
		return map[string]any{"matchLabels": map[string]any{key: value}}
	}
	expr := func(key, op string, values ...any) map[string]any {
		e := map[string]any{"key": key, "operator": op}
		if len(values) > 0 {
			e["values"] = values
		}
		return map[string]any{"matchExpressions": []any{e}}
	}
	cases := []struct {
		name     string
		selector map[string]any
		want     bool
	}{
		{"empty selector", map[string]any{}, true},
		{"plain key", ml("app", "api"), true},
		{"plain key mismatch", ml("app", "db"), false},
		{"k8s prefix", ml("k8s:app", "api"), true},
		{"any prefix", ml("any:app", "api"), true},
		{"pod namespace with k8s prefix", ml("k8s:io.kubernetes.pod.namespace", "prod"), true},
		{"pod namespace unprefixed", ml("io.kubernetes.pod.namespace", "prod"), true},
		{"other pod namespace", ml("k8s:io.kubernetes.pod.namespace", "dev"), false},
		{"namespace NotIn excludes own", expr("k8s:io.kubernetes.pod.namespace", "NotIn", "prod"), false},
		{"namespace NotIn other", expr("k8s:io.kubernetes.pod.namespace", "NotIn", "kube-system"), true},
		{"namespace label", ml("k8s:io.cilium.k8s.namespace.labels.team", "core"), true},
		{"namespace label from pod ignored", ml("io.cilium.k8s.namespace.labels.team", "platform"), false},
		{"namespace metadata name", ml("k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name", "prod"), true},
		{"service account", ml("k8s:io.cilium.k8s.policy.serviceaccount", "api"), true},
		{"other service account", ml("io.cilium.k8s.policy.serviceaccount", "default"), false},
		{"reserved key never matches", expr("reserved:host", "Exists"), false},
		{"reserved short form never matches", expr("$host", "Exists"), false},
		{"reserved key absent", expr("reserved:host", "DoesNotExist"), true},
		{"reserved NotIn with plain key", map[string]any{"matchLabels": map[string]any{"app": "api"}, "matchExpressions": []any{map[string]any{"key": "reserved:world", "operator": "NotIn", "values": []any{""}}}}, true},
		{"reserved matchLabels", ml("reserved:host", ""), false},
		{"prefixed and plain both required", map[string]any{"matchLabels": map[string]any{"k8s:app": "api", "app": "db"}}, false},
		{"prefixed and plain agree", map[string]any{"matchLabels": map[string]any{"k8s:app": "api", "any:app": "api"}}, true},
		{"no label selector fields", map[string]any{"nodeSelector": map[string]any{}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, ciliumSelectorMatchesPod(c.selector, pod, namespaceLabels))
		})
	}

	// Synthetic: a pod without serviceAccountName gets "default" on admission.
	bare := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "prod"}}
	assert.True(t, ciliumSelectorMatchesPod(ml("k8s:io.cilium.k8s.policy.serviceaccount", "default"), bare, nil))
}

func TestCniRuleIsCatchAllDenyCiliumEntities(t *testing.T) {
	// Synthetic: Cilium deny rule shapes; no cluster was read for these.
	cases := []struct {
		name string
		rule map[string]any
		want bool
	}{
		{"empty rule", map[string]any{}, true},
		{"entity all", map[string]any{"toEntities": []any{"all"}}, true},
		{"entity all with another entity", map[string]any{"toEntities": []any{"cluster", "all"}}, true},
		{"entity world leaves the cluster open", map[string]any{"toEntities": []any{"world"}}, false},
		{"entity cluster", map[string]any{"toEntities": []any{"cluster"}}, false},
		{"entity all on one port", map[string]any{
			"toEntities": []any{"all"},
			"toPorts":    []any{map[string]any{"ports": []any{map[string]any{"port": "443"}}}},
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, cniRuleIsCatchAllDeny(c.rule, "cilium", "egress"))
		})
	}
}

func TestCiliumScopedDenyIsNotDefaultDeny(t *testing.T) {
	policy := newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "deny-world", map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
		"egressDeny": []any{map[string]any{
			"toCIDR": []any{"203.0.113.0/24"},
		}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"cilium egress default-deny was not observed",
		"cilium ingress policy was not observed",
	}, args[0]["coverageGaps"].Value)
}

func TestCiliumClusterwideNetworkPolicyCoverageArgs(t *testing.T) {
	policy := newUnstructured("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "cluster-deny", map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"role": "edge"}},
		"egressDeny":       []any{map[string]any{}},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, "ciliumclusterwidenetworkpolicy::cluster-deny", args[0]["__id"].Value)
	assert.Equal(t, []any{"CiliumClusterwideNetworkPolicy:cluster-deny"}, args[0]["ciliumPolicies"].Value)
	assert.Equal(t, false, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, true, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{"cilium ingress policy was not observed"}, args[0]["coverageGaps"].Value)
}

func TestCiliumNetworkPolicyEnableDefaultDenyFalse(t *testing.T) {
	policy := newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "observe-only", map[string]any{
		"endpointSelector":  map[string]any{"matchLabels": map[string]any{"app": "web"}},
		"ingress":           []any{map[string]any{}},
		"enableDefaultDeny": map[string]any{"ingress": false},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, []any{
		"cilium egress policy was not observed",
		"cilium ingress default-deny was not observed",
	}, args[0]["coverageGaps"].Value)
}

func TestCiliumEnableDefaultDenyWithoutRulesDoesNotCoverDirection(t *testing.T) {
	policy := newUnstructured("cilium.io/v2", "CiliumNetworkPolicy", "prod", "metadata-only", map[string]any{
		"endpointSelector":  map[string]any{"matchLabels": map[string]any{"app": "web"}},
		"enableDefaultDeny": map[string]any{"ingress": true, "egress": true},
	})

	args := networkPolicyCoverageArgsFromUnstructured(policy)

	require.Len(t, args, 1)
	assert.Equal(t, false, args[0]["defaultDenyIngress"].Value)
	assert.Equal(t, false, args[0]["defaultDenyEgress"].Value)
	assert.Equal(t, []any{
		"cilium egress policy was not observed",
		"cilium ingress policy was not observed",
	}, args[0]["coverageGaps"].Value)
}

func TestOptionalResourceNotFound(t *testing.T) {
	assert.True(t, optionalResourceNotFound(errors.New(`could not find api kind "widgets.v1.example.com"`)))
	assert.True(t, optionalResourceNotFound(apierrors.NewNotFound(schema.GroupResource{Group: "example.com", Resource: "widgets"}, "example")))
	assert.False(t, optionalResourceNotFound(errors.New("widgets.v1.example.com is forbidden")))
	assert.True(t, optionalResourceUnavailable(errors.New(`could not find api kind "widgets.v1.example.com"`)))
	assert.True(t, optionalResourceUnavailable(apierrors.NewForbidden(schema.GroupResource{Group: "example.com", Resource: "widgets"}, "example", errors.New("denied"))))
	assert.True(t, optionalResourceUnavailable(errors.New("widgets.v1.example.com is forbidden")))
}

func TestOptionalNetworkPolicyCoverageKindsIncludeMultiNetworkPolicyVersions(t *testing.T) {
	assert.Contains(t, optionalNetworkPolicyCoverageKinds, "adminnetworkpolicies.v1alpha1.policy.networking.k8s.io")
	assert.Contains(t, optionalNetworkPolicyCoverageKinds, "baselineadminnetworkpolicies.v1alpha1.policy.networking.k8s.io")
	assert.Contains(t, optionalNetworkPolicyCoverageKinds, "multi-networkpolicies.v1beta1.k8s.cni.cncf.io")
	assert.Contains(t, optionalNetworkPolicyCoverageKinds, "multi-networkpolicies.v1beta2.k8s.cni.cncf.io")
}

func TestOptionalGatewayRouteExposureKindsIncludeAllGatewayRouteTypes(t *testing.T) {
	assert.Contains(t, optionalGatewayRouteExposureKinds, "httproutes.v1.gateway.networking.k8s.io")
	assert.Contains(t, optionalGatewayRouteExposureKinds, "grpcroutes.v1.gateway.networking.k8s.io")
	assert.Contains(t, optionalGatewayRouteExposureKinds, "tlsroutes.v1alpha2.gateway.networking.k8s.io")
	assert.Contains(t, optionalGatewayRouteExposureKinds, "tcproutes.v1alpha2.gateway.networking.k8s.io")
	assert.Contains(t, optionalGatewayRouteExposureKinds, "udproutes.v1alpha2.gateway.networking.k8s.io")
	assert.Contains(t, tlsRouteResourceKinds, "tlsroutes.v1.gateway.networking.k8s.io")
	assert.Contains(t, tlsRouteResourceKinds, "tlsroutes.v1beta1.gateway.networking.k8s.io")
	assert.Contains(t, tlsRouteResourceKinds, "tlsroutes.v1alpha2.gateway.networking.k8s.io")
	assert.Contains(t, tcpRouteResourceKinds, "tcproutes.v1.gateway.networking.k8s.io")
	assert.Contains(t, tcpRouteResourceKinds, "tcproutes.v1beta1.gateway.networking.k8s.io")
	assert.Contains(t, tcpRouteResourceKinds, "tcproutes.v1alpha2.gateway.networking.k8s.io")
	assert.Contains(t, udpRouteResourceKinds, "udproutes.v1.gateway.networking.k8s.io")
	assert.Contains(t, udpRouteResourceKinds, "udproutes.v1beta1.gateway.networking.k8s.io")
	assert.Contains(t, udpRouteResourceKinds, "udproutes.v1alpha2.gateway.networking.k8s.io")
}

func TestOptionalGatewayExposureKindsIncludeGatewayVersions(t *testing.T) {
	assert.Contains(t, optionalGatewayExposureKinds, "gateways.v1.gateway.networking.k8s.io")
	assert.Contains(t, optionalGatewayExposureKinds, "gateways.v1beta1.gateway.networking.k8s.io")
}

func TestGatewayFromUnstructuredV1Beta1(t *testing.T) {
	gw := newUnstructured("gateway.networking.k8s.io/v1beta1", "Gateway", "prod", "edge", map[string]any{
		"listeners": []any{map[string]any{
			"name":     "https",
			"port":     int64(443),
			"protocol": "HTTPS",
		}},
	})
	gw.Object["status"] = map[string]any{
		"addresses": []any{map[string]any{"value": "8.8.8.8"}},
	}

	converted := gatewayFromUnstructured(gw)

	require.NotNil(t, converted)
	assert.Equal(t, "prod", converted.Namespace)
	assert.Equal(t, "edge", converted.Name)
	assert.Equal(t, "8.8.8.8", converted.Status.Addresses[0].Value)
}

type fakeNamespacedNetworkObject struct {
	namespace string
}

func (f fakeNamespacedNetworkObject) GetNamespace() *plugin.TValue[string] {
	return &plugin.TValue[string]{Data: f.namespace}
}

func TestNetworkObjectVisibleInNamespaceIncludesClusterScoped(t *testing.T) {
	assert.True(t, networkObjectVisibleInNamespace(fakeNamespacedNetworkObject{namespace: "prod"}, "prod"))
	assert.True(t, networkObjectVisibleInNamespace(fakeNamespacedNetworkObject{}, "prod"))
	assert.False(t, networkObjectVisibleInNamespace(fakeNamespacedNetworkObject{namespace: "dev"}, "prod"))
	assert.False(t, networkObjectVisibleInNamespace(struct{}{}, "prod"))
}

func TestOptionalHBNKindsIncludeLegacyAndStableFamilies(t *testing.T) {
	assert.Contains(t, optionalHBNNetworkExposureKinds, "inbounds.v1alpha1.network.t-caas.telekom.com")
	assert.Contains(t, optionalHBNStableEgressKinds, "vrfs.v1alpha1.network.t-caas.telekom.com")
	assert.Contains(t, optionalHBNStableEgressKinds, "outbounds.v1alpha1.network.t-caas.telekom.com")
	assert.Contains(t, optionalHBNStableEgressKinds, "networkconnectors.v1alpha1.network-connector.sylvaproject.org")
}

func TestEnabledHBNOptionalKindsRespectOptions(t *testing.T) {
	settings := networkInventorySettings{hbnEnabled: false, hbnIncludeLegacyResources: true}
	assert.Empty(t, enabledHBNOptionalKinds(settings, optionalHBNNetworkExposureKinds))

	settings = networkInventorySettings{hbnEnabled: true, hbnIncludeLegacyResources: false}
	kinds := enabledHBNOptionalKinds(settings, optionalHBNNetworkExposureKinds)
	assert.Contains(t, kinds, "inbounds.v1alpha1.network-connector.sylvaproject.org")
	assert.NotContains(t, kinds, "inbounds.v1alpha1.network.t-caas.telekom.com")
	assert.NotContains(t, kinds, "inbounds.v1alpha1.networking.t-caas.telekom.com")
}

func TestEnabledNetworkPolicyCoverageKindsRespectMultiNetworkPolicyOption(t *testing.T) {
	settings := networkInventorySettings{multiNetworkPolicyEnabled: false}
	kinds := enabledNetworkPolicyCoverageKinds(settings)

	assert.NotContains(t, kinds, "multi-networkpolicies.v1beta1.k8s.cni.cncf.io")
	assert.NotContains(t, kinds, "multinetworkpolicies.v1beta1.k8s.cni.cncf.io")
	assert.Contains(t, kinds, "adminnetworkpolicies.v1alpha1.policy.networking.k8s.io")
	assert.Contains(t, kinds, "ciliumnetworkpolicies.v2.cilium.io")
}

func newUnstructured(apiVersion, kind, namespace, name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": spec,
	}}
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		panic(err)
	}
	u.SetGroupVersionKind(gv.WithKind(kind))
	u.SetNamespace(namespace)
	u.SetName(name)
	return u
}

func coverageArgsWithInterface(t *testing.T, args []map[string]*llx.RawData, want string) map[string]*llx.RawData {
	t.Helper()
	for _, item := range args {
		for _, iface := range item["interfaces"].Value.([]any) {
			if iface == want {
				return item
			}
		}
	}
	require.Failf(t, "coverage interface not found", "wanted interface %q", want)
	return nil
}

func coverageArgsWithPolicyRef(t *testing.T, args []map[string]*llx.RawData, want string) map[string]*llx.RawData {
	t.Helper()
	for _, item := range args {
		if item["policyRef"].Value == want {
			return item
		}
	}
	require.Failf(t, "coverage policyRef not found", "wanted policyRef %q", want)
	return nil
}

func TestClassifyAddressInternalCloudLoadBalancerHostname(t *testing.T) {
	// AWS names an internal ALB/CLB with an internal- prefix and never applies it
	// to an internet-facing one, so the prefix is a safe negative signal.
	assert.Equal(t, "internalHostname",
		classifyAddress("internal-bba-prod-ptp-2120307359.eu-central-1.elb.amazonaws.com"))
	// An internet-facing load balancer of the same shape stays internet-reachable.
	assert.Equal(t, "hostname",
		classifyAddress("bba-prod-ptp-2120307359.eu-central-1.elb.amazonaws.com"))
	// NLB DNS layout puts the region after .elb.; the prefix rule still applies.
	assert.Equal(t, "internalHostname",
		classifyAddress("internal-sftpgo-sftp-e4600cc5.elb.eu-central-1.amazonaws.com"))
	// The prefix alone must not be enough outside AWS load balancer domains.
	assert.Equal(t, "hostname", classifyAddress("internal-tools.example.com"))
}

func TestServiceNetworkExposureArgsInternalSchemeAnnotation(t *testing.T) {
	// An internal NLB's DNS name is indistinguishable from an internet-facing one,
	// so only the declared scheme reveals that it is VPC-only.
	svc := &corev1.Service{
		Name:        "sftpgo-sftp",
		Namespace:   "sftpgo",
		Annotations: map[string]string{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeLoadBalancer,
			Ports: []corev1.ServicePort{{Port: 22, Protocol: corev1.ProtocolTCP}},
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{{
					Hostname: "sftpgo-sftp-e4600cc5a973d130.elb.eu-central-1.amazonaws.com",
				}},
			},
		},
	}

	args := serviceNetworkExposureArgs(svc, nil, false)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "internalLoadBalancerScheme", args[0]["exposureReason"].Value)
}

func TestServiceNetworkExposureArgsInternetFacingSchemeStaysExposed(t *testing.T) {
	// Guard against the annotation check over-reaching: an explicitly
	// internet-facing scheme must remain flagged.
	svc := &corev1.Service{
		Name:        "sftpgo-sftp",
		Namespace:   "sftpgo",
		Annotations: map[string]string{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeLoadBalancer,
			Ports: []corev1.ServicePort{{Port: 22, Protocol: corev1.ProtocolTCP}},
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{{
					Hostname: "sftpgo-sftp-e4600cc5a973d130.elb.eu-central-1.amazonaws.com",
				}},
			},
		},
	}

	args := serviceNetworkExposureArgs(svc, nil, false)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "publicLoadBalancerAddress", args[0]["exposureReason"].Value)
}

// Synthetic: no node in the test cluster has a public address. The cases cover
// each LoadBalancer outcome that is not internet-facing on its own, with a
// public node address present.
func TestServiceNetworkExposureArgsLoadBalancerNodePortsOnPublicNodes(t *testing.T) {
	internalNLB := map[string]string{"service.beta.kubernetes.io/aws-load-balancer-internal": "true"}
	internalGKE := map[string]string{"networking.gke.io/load-balancer-type": "Internal"}
	nlbHostname := []corev1.LoadBalancerIngress{{Hostname: "a1b2c3-0123456789.elb.eu-central-1.amazonaws.com"}}
	allocated := []corev1.ServicePort{{Port: 443, NodePort: 31443, Protocol: corev1.ProtocolTCP}}
	unallocated := []corev1.ServicePort{{Port: 443, Protocol: corev1.ProtocolTCP}}
	off := false

	tests := []struct {
		name         string
		annotations  map[string]string
		ports        []corev1.ServicePort
		allocate     *bool
		sourceRanges []string
		ingress      []corev1.LoadBalancerIngress
		nodes        []string
		exposed      bool
		reason       string
		addresses    []any
	}{
		{
			name: "internal scheme, public node", annotations: internalNLB, ports: allocated, ingress: nlbHostname,
			nodes: []string{"1.2.3.4"}, exposed: true, reason: "nodePortPublicNode",
			addresses: []any{"1.2.3.4", "a1b2c3-0123456789.elb.eu-central-1.amazonaws.com"},
		},
		{
			name: "internal scheme, no public node", annotations: internalNLB, ports: allocated, ingress: nlbHostname,
			exposed: false, reason: "internalLoadBalancerScheme",
			addresses: []any{"a1b2c3-0123456789.elb.eu-central-1.amazonaws.com"},
		},
		{
			name: "private address, NodePort not yet allocated, public node", annotations: internalGKE, ports: unallocated,
			ingress: []corev1.LoadBalancerIngress{{IP: "10.0.0.5"}}, nodes: []string{"1.2.3.4"},
			exposed: true, reason: "nodePortPublicNode", addresses: []any{"1.2.3.4", "10.0.0.5"},
		},
		{
			name: "NodePort allocation disabled", annotations: internalNLB, ports: unallocated, allocate: &off, ingress: nlbHostname,
			nodes: []string{"1.2.3.4"}, exposed: false, reason: "internalLoadBalancerScheme",
			addresses: []any{"a1b2c3-0123456789.elb.eu-central-1.amazonaws.com"},
		},
		{
			name: "restricted source range, public node", ports: allocated, sourceRanges: []string{"10.0.0.0/8"},
			ingress: []corev1.LoadBalancerIngress{{IP: "8.8.4.4"}}, nodes: []string{"1.2.3.4"},
			exposed: true, reason: "nodePortPublicNode", addresses: []any{"1.2.3.4", "8.8.4.4"},
		},
		{
			name: "public load balancer keeps its reason", ports: allocated,
			ingress: []corev1.LoadBalancerIngress{{IP: "8.8.4.4"}}, nodes: []string{"1.2.3.4"},
			exposed: true, reason: "publicLoadBalancerAddress", addresses: []any{"8.8.4.4"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &corev1.Service{
				Name: "api", Namespace: "prod", Annotations: tt.annotations,
				Spec: corev1.ServiceSpec{
					Type:                          corev1.ServiceTypeLoadBalancer,
					Ports:                         tt.ports,
					AllocateLoadBalancerNodePorts: tt.allocate,
					LoadBalancerSourceRanges:      tt.sourceRanges,
				},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: tt.ingress}},
			}
			args := serviceNetworkExposureArgs(svc, tt.nodes, false)
			require.Len(t, args, 1)
			assert.Equal(t, tt.exposed, args[0]["internetExposed"].Value)
			assert.Equal(t, tt.reason, args[0]["exposureReason"].Value)
			assert.Equal(t, tt.addresses, args[0]["addresses"].Value)
		})
	}
}

// Synthetic: no cluster was read for these. Hostnames follow the AWS
// documented layouts: Classic and Application Load Balancers
// <name>-<id>.<region>.elb.amazonaws.com (internal ones prefixed internal-),
// Network Load Balancers <name>-<id>.elb.<region>.amazonaws.com.
func TestAddressIsUnambiguouslyPublic(t *testing.T) {
	tests := []struct {
		address string
		want    bool
	}{
		{"8.8.4.4", true},
		{"2001:4860:4860::8888", true},
		{"10.0.0.5", false},
		{"100.64.0.1", false},
		{"a1b2c3d4e5f6-1234567890.eu-central-1.elb.amazonaws.com", true},
		{"A1B2C3D4E5F6-1234567890.EU-CENTRAL-1.ELB.AMAZONAWS.COM.", true},
		{"dualstack.web-1234567890.us-east-1.elb.amazonaws.com", true},
		{"dualstack.internal-web-1234567890.eu-central-1.elb.amazonaws.com", false},
		{"web-1234567890.cn-north-1.elb.amazonaws.com.cn", true},
		{"internal-web-1234567890.eu-central-1.elb.amazonaws.com", false},
		{"internal-web-1234567890.cn-north-1.elb.amazonaws.com.cn", false},
		{"web-0123456789abcdef.elb.eu-central-1.amazonaws.com", false},
		{"lb.example.net", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			assert.Equal(t, tt.want, addressIsUnambiguouslyPublic(tt.address))
		})
	}
}

// Synthetic: no cluster was read for these. Each case pairs an internal-LB
// annotation, loadBalancerSourceRanges and spec.externalIPs with a published
// status address, covering where the annotation must and must not decide.
func TestServiceNetworkExposureArgsInternalAnnotationVersusStatus(t *testing.T) {
	awsScheme := map[string]string{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}
	azureInternal := map[string]string{"service.beta.kubernetes.io/azure-load-balancer-internal": "true"}
	host := func(h string) []corev1.LoadBalancerIngress { return []corev1.LoadBalancerIngress{{Hostname: h}} }
	ip := func(a string) []corev1.LoadBalancerIngress { return []corev1.LoadBalancerIngress{{IP: a}} }
	const (
		clb         = "a1b2c3d4e5f6-1234567890.eu-central-1.elb.amazonaws.com"
		internalCLB = "internal-a1b2c3d4e5f6-1234567890.eu-central-1.elb.amazonaws.com"
		nlb         = "web-0123456789abcdef.elb.eu-central-1.amazonaws.com"
	)

	tests := []struct {
		name         string
		annotations  map[string]string
		ingress      []corev1.LoadBalancerIngress
		externalIPs  []string
		sourceRanges []string
		exposed      bool
		reason       string
		confidence   string
	}{
		{
			name:        "aws scheme annotation ignored by the in-tree controller, internet-facing CLB",
			annotations: awsScheme, ingress: host(clb),
			exposed: true, reason: "publicLoadBalancerAddress", confidence: "high",
		},
		{
			name:        "azure internal annotation on another cloud, public IP",
			annotations: azureInternal, ingress: ip("8.8.4.4"),
			exposed: true, reason: "publicLoadBalancerAddress", confidence: "high",
		},
		{
			name:        "annotation ignored, public IP behind private source ranges",
			annotations: azureInternal, ingress: ip("8.8.4.4"), sourceRanges: []string{"10.0.0.0/8"},
			exposed: false, reason: "restrictedLoadBalancerSourceRange", confidence: "high",
		},
		{
			name:        "annotation on an NLB name keeps the internal scheme",
			annotations: awsScheme, ingress: host(nlb),
			exposed: false, reason: "internalLoadBalancerScheme", confidence: "high",
		},
		{
			name:        "annotation on a non-AWS hostname keeps the internal scheme",
			annotations: azureInternal, ingress: host("lb.example.net"),
			exposed: false, reason: "internalLoadBalancerScheme", confidence: "high",
		},
		{
			name:        "internal- CLB name is private on its own",
			annotations: awsScheme, ingress: host(internalCLB),
			exposed: false, reason: "privateLoadBalancerAddress", confidence: "high",
		},
		{
			name:        "private IP with annotation",
			annotations: azureInternal, ingress: ip("10.0.0.5"),
			exposed: false, reason: "privateLoadBalancerAddress", confidence: "high",
		},
		{
			name:        "public externalIP is served despite the internal scheme",
			annotations: awsScheme, ingress: host(nlb), externalIPs: []string{"8.8.8.8"},
			exposed: true, reason: "externalIP", confidence: "medium",
		},
		{
			name:    "public externalIP is served despite private source ranges",
			ingress: ip("8.8.4.4"), externalIPs: []string{"8.8.8.8"}, sourceRanges: []string{"10.0.0.0/8"},
			exposed: true, reason: "externalIP", confidence: "medium",
		},
		{
			name:        "private externalIP does not lift the internal scheme",
			annotations: awsScheme, ingress: host(nlb), externalIPs: []string{"10.0.0.9"},
			exposed: false, reason: "internalLoadBalancerScheme", confidence: "high",
		},
		{
			name:        "public externalIP while the load balancer is pending",
			externalIPs: []string{"8.8.8.8"},
			exposed:     true, reason: "externalIP", confidence: "medium",
		},
		{
			name:        "private externalIP does not hide a pending load balancer",
			externalIPs: []string{"10.0.0.9"},
			exposed:     false, reason: "loadBalancerPending", confidence: "low",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			off := false
			svc := &corev1.Service{
				Name: "web", Namespace: "prod", Annotations: tt.annotations,
				Spec: corev1.ServiceSpec{
					Type:                          corev1.ServiceTypeLoadBalancer,
					Ports:                         []corev1.ServicePort{{Port: 443, Protocol: corev1.ProtocolTCP}},
					AllocateLoadBalancerNodePorts: &off,
					ExternalIPs:                   tt.externalIPs,
					LoadBalancerSourceRanges:      tt.sourceRanges,
				},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: tt.ingress}},
			}
			args := serviceNetworkExposureArgs(svc, nil, false)
			require.Len(t, args, 1)
			assert.Equal(t, tt.exposed, args[0]["internetExposed"].Value)
			assert.Equal(t, tt.reason, args[0]["exposureReason"].Value)
			assert.Equal(t, tt.confidence, args[0]["confidence"].Value)
		})
	}
}

// Synthetic: no cluster was read for these. A stale ALB scheme annotation
// on an Ingress that another controller published.
func TestIngressNetworkExposureArgsInternalAnnotationVersusStatus(t *testing.T) {
	scheme := map[string]string{"alb.ingress.kubernetes.io/scheme": "internal"}
	tests := []struct {
		name    string
		ingress []networkingv1.IngressLoadBalancerIngress
		exposed bool
		reason  string
	}{
		{
			name:    "public IP from another controller",
			ingress: []networkingv1.IngressLoadBalancerIngress{{IP: "8.8.4.4"}},
			exposed: true, reason: "publicIngressAddress",
		},
		{
			name:    "internet-facing ALB name",
			ingress: []networkingv1.IngressLoadBalancerIngress{{Hostname: "k8s-web-1234567890.eu-central-1.elb.amazonaws.com"}},
			exposed: true, reason: "publicIngressAddress",
		},
		{
			name:    "NLB name stays internal",
			ingress: []networkingv1.IngressLoadBalancerIngress{{Hostname: "web-0123456789abcdef.elb.eu-central-1.amazonaws.com"}},
			exposed: false, reason: "internalLoadBalancerScheme",
		},
		{
			name:    "private IP",
			ingress: []networkingv1.IngressLoadBalancerIngress{{IP: "10.0.0.5"}},
			exposed: false, reason: "internalLoadBalancerScheme",
		},
		{
			name:    "no published address, public rule host",
			exposed: false, reason: "internalLoadBalancerScheme",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ing := &networkingv1.Ingress{
				Name: "web", Namespace: "prod", Annotations: scheme,
				Spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{{Host: "app.example.com"}}},
				Status: networkingv1.IngressStatus{
					LoadBalancer: networkingv1.IngressLoadBalancerStatus{Ingress: tt.ingress},
				},
			}
			args := ingressNetworkExposureArgs(ing)
			require.Len(t, args, 1)
			assert.Equal(t, tt.exposed, args[0]["internetExposed"].Value)
			assert.Equal(t, tt.reason, args[0]["exposureReason"].Value)
		})
	}
}

func TestIngressNetworkExposureArgsInternalSchemeAnnotation(t *testing.T) {
	// The published address is an internal ALB and the rule host is an ordinary
	// public-looking name; the declared scheme must keep this off the exposed list.
	ing := &networkingv1.Ingress{
		Name:        "bba-prod-ptp",
		Namespace:   "bba-prod-ptp",
		Annotations: map[string]string{"alb.ingress.kubernetes.io/scheme": "internal"},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: "plan.example.com"}},
		},
		Status: networkingv1.IngressStatus{
			LoadBalancer: networkingv1.IngressLoadBalancerStatus{
				Ingress: []networkingv1.IngressLoadBalancerIngress{{
					Hostname: "internal-bba-prod-ptp-2120307359.eu-central-1.elb.amazonaws.com",
				}},
			},
		},
	}

	args := ingressNetworkExposureArgs(ing)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "internalLoadBalancerScheme", args[0]["exposureReason"].Value)
}

func TestIngressNetworkExposureArgsUnannotatedInternalAlbNotExposed(t *testing.T) {
	// The AWS Load Balancer Controller defaults to an internal scheme, so an
	// unannotated Ingress on an internal- ALB must be classified from its address.
	// The rule host is a public-looking name on purpose: an Ingress essentially
	// always defines one, and it must not override the published internal address.
	ing := &networkingv1.Ingress{
		Name: "atp-prod-ptp", Namespace: "atp-prod-ptp",
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: "plan.atp.example.com"}},
		},
		Status: networkingv1.IngressStatus{
			LoadBalancer: networkingv1.IngressLoadBalancerStatus{
				Ingress: []networkingv1.IngressLoadBalancerIngress{{
					Hostname: "internal-atp-prod-ptp-1954117370.eu-central-1.elb.amazonaws.com",
				}},
			},
		},
	}

	args := ingressNetworkExposureArgs(ing)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "privateIngressAddress", args[0]["exposureReason"].Value)
	// The reported address set still unions both, so the evidence stays complete.
	assert.Equal(t, []any{
		"internal-atp-prod-ptp-1954117370.eu-central-1.elb.amazonaws.com",
		"plan.atp.example.com",
	}, args[0]["addresses"].Value)
}

func TestIngressNetworkExposureArgsPublicAlbWithRuleHostStaysExposed(t *testing.T) {
	// Mirror of the test above: a genuinely internet-facing ALB must remain flagged
	// once reachability is read from the published address instead of the rule host.
	ing := &networkingv1.Ingress{
		Name: "nbe-prod-public", Namespace: "nbe-prod-ptp",
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: "plan.nbe.example.com"}},
		},
		Status: networkingv1.IngressStatus{
			LoadBalancer: networkingv1.IngressLoadBalancerStatus{
				Ingress: []networkingv1.IngressLoadBalancerIngress{{
					Hostname: "nbe-prod-public-795082853.eu-central-1.elb.amazonaws.com",
				}},
			},
		},
	}

	args := ingressNetworkExposureArgs(ing)
	require.Len(t, args, 1)

	assert.Equal(t, true, args[0]["internetExposed"].Value)
	assert.Equal(t, "publicIngressAddress", args[0]["exposureReason"].Value)
}

func TestIngressNetworkExposureArgsPrivateIpWithPublicRuleHost(t *testing.T) {
	// Not AWS-specific: an Ingress published on a private IP is internal, however
	// public its rule hostnames look.
	ing := &networkingv1.Ingress{
		Name: "onprem", Namespace: "prod",
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: "app.example.com"}},
		},
		Status: networkingv1.IngressStatus{
			LoadBalancer: networkingv1.IngressLoadBalancerStatus{
				Ingress: []networkingv1.IngressLoadBalancerIngress{{IP: "10.0.0.5"}},
			},
		},
	}

	args := ingressNetworkExposureArgs(ing)
	require.Len(t, args, 1)

	assert.Equal(t, false, args[0]["internetExposed"].Value)
	assert.Equal(t, "privateIngressAddress", args[0]["exposureReason"].Value)
}

func TestAdminNetworkPolicyHasCatchAllDenyAction(t *testing.T) {
	// Synthetic: AdminNetworkPolicy rule shapes; no cluster was read for these.
	networksPeer := func(cidrs ...any) any { return map[string]any{"networks": cidrs} }
	rule := func(action string, peers ...any) any {
		return map[string]any{"action": action, "to": peers}
	}
	cases := []struct {
		name  string
		rules []any
		want  bool
	}{
		{"deny with no peers", []any{rule("Deny")}, true},
		{"deny 0.0.0.0/0 and ::/0", []any{rule("Deny", networksPeer("0.0.0.0/0", "::/0"))}, true},
		{"deny 0.0.0.0/0 and ::/0 across peers", []any{rule("Deny", networksPeer("0.0.0.0/0"), networksPeer("::/0"))}, true},
		{"deny 0.0.0.0/0 leaves IPv6 open", []any{rule("Deny", networksPeer("0.0.0.0/0"))}, false},
		{"deny ::/0 leaves IPv4 open", []any{rule("Deny", networksPeer("::/0"))}, false},
		{"deny v4 halves in one peer", []any{rule("Deny", networksPeer("0.0.0.0/1", "128.0.0.0/1", "::/0"))}, true},
		{"deny v4 halves across peers", []any{rule("Deny", networksPeer("0.0.0.0/1"), networksPeer("128.0.0.0/1"), networksPeer("::/0"))}, true},
		{"deny one v4 half", []any{rule("Deny", networksPeer("0.0.0.0/1", "::/0"))}, false},
		{"deny private range", []any{rule("Deny", networksPeer("10.0.0.0/8"))}, false},
		{"deny with host bits set is read strictly", []any{rule("Deny", networksPeer("1.2.3.4/0", "::/0"))}, false},
		{"deny v4-mapped v6 is not all of v4", []any{rule("Deny", networksPeer("::ffff:0.0.0.0/96", "::/0"))}, false},
		{"deny empty namespaces selector covers only the cluster's pods", []any{rule("Deny", map[string]any{"namespaces": map[string]any{}})}, false},
		{"deny pods in every namespace covers only the cluster's pods", []any{rule("Deny", map[string]any{"pods": map[string]any{
			"namespaceSelector": map[string]any{}, "podSelector": map[string]any{},
		}})}, false},
		{"deny empty nodes selector covers only node addresses", []any{rule("Deny", map[string]any{"nodes": map[string]any{}})}, false},
		{"deny every namespace, node and network", []any{rule("Deny",
			map[string]any{"namespaces": map[string]any{}},
			map[string]any{"nodes": map[string]any{}},
			networksPeer("0.0.0.0/0", "::/0"),
		)}, true},
		{"allow every namespace before a catch-all deny", []any{
			rule("Allow", map[string]any{"namespaces": map[string]any{}}),
			rule("Deny"),
		}, false},
		{"deny labelled pods in every namespace", []any{rule("Deny", map[string]any{"pods": map[string]any{
			"namespaceSelector": map[string]any{}, "podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
		}})}, false},
		{"deny every pod of labelled namespaces", []any{rule("Deny", map[string]any{"pods": map[string]any{
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "core"}}, "podSelector": map[string]any{},
		}})}, false},
		{"allow halves before a catch-all deny", []any{
			rule("Allow", networksPeer("0.0.0.0/1", "128.0.0.0/1")),
			rule("Deny"),
		}, false},
		{"narrow allow before a catch-all deny", []any{
			rule("Allow", networksPeer("10.0.0.0/8")),
			rule("Deny"),
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, adminNetworkPolicyHasCatchAllDenyAction(c.rules, "to"))
		})
	}
}

// Synthetic: kind:namespace:name refs of the requested kind parse; other
// kinds, cluster-scoped and malformed refs do not.
func TestParseNamespacedSourceRef(t *testing.T) {
	ns, name, ok := parseNamespacedSourceRef("Pod:prod:api-0", "Pod")
	assert.True(t, ok)
	assert.Equal(t, "prod", ns)
	assert.Equal(t, "api-0", name)

	for _, ref := range []string{"", "Pod:api-0", "NetworkPolicy:prod:api", "Pod::api-0", "Pod:prod:", "Pod:prod:api:0"} {
		_, _, ok := parseNamespacedSourceRef(ref, "Pod")
		assert.False(t, ok, ref)
	}
}

// Synthetic: each pod's primary-interface coverage, its pod and its native
// policies, built from testdata/pod_networkpolicies.yaml.
func TestPodNetworkPolicyCoverage(t *testing.T) {
	runtime := podNetworkPoliciesRuntime(t)
	cases := []struct {
		namespace, name    string
		defaultDenyIngress bool
		policies           []string
	}{
		{"team-a", "api", true, []string{"team-a/api-ingress", "team-a/default-deny"}},
		{"team-a", "worker", true, []string{"team-a/default-deny"}},
		{"team-b", "api", false, []string{}},
		{"team-b", "web", false, []string{"team-b/web-allow-all"}},
	}
	for _, c := range cases {
		t.Run(c.namespace+"/"+c.name, func(t *testing.T) {
			pod := podByName(t, runtime, c.namespace, c.name)
			coverage := pod.GetNetworkPolicyCoverage()
			require.NoError(t, coverage.Error)
			require.NotNil(t, coverage.Data)
			assert.Equal(t, "primary-interface:"+c.namespace+":"+c.name, coverage.Data.__id)
			assert.Equal(t, c.defaultDenyIngress, coverage.Data.DefaultDenyIngress.Data)

			back := coverage.Data.GetPod()
			require.NoError(t, back.Error)
			assert.Same(t, pod, back.Data)

			policies := coverage.Data.GetNetworkPolicies()
			require.NoError(t, policies.Error)
			assert.ElementsMatch(t, c.policies, networkPolicyNames(policies.Data))
		})
	}
}

// Synthetic: a selector-level coverage record has no workloadRef, so pod is
// null, while its networkPolicies still resolve.
func TestNetworkPolicyCoverageSelectorRecord(t *testing.T) {
	runtime := podNetworkPoliciesRuntime(t)
	root, err := k8sRoot(runtime)
	require.NoError(t, err)
	coverages := root.GetNetworkPolicyCoverages()
	require.NoError(t, coverages.Error)

	var selector *mqlK8sNetworkPolicyCoverage
	for _, item := range coverages.Data {
		c := item.(*mqlK8sNetworkPolicyCoverage)
		if c.PolicyRef.Data == "NetworkPolicy:team-b:web-allow-all" && c.WorkloadRef.Data == "" {
			selector = c
		}
	}
	require.NotNil(t, selector)
	pod := selector.GetPod()
	require.NoError(t, pod.Error)
	assert.Nil(t, pod.Data)
	assert.True(t, pod.IsNull())

	policies := selector.GetNetworkPolicies()
	require.NoError(t, policies.Error)
	assert.Equal(t, []string{"team-b/web-allow-all"}, networkPolicyNames(policies.Data))
}

// Synthetic: a pod with no coverage record (not in the cluster's pod list)
// gets a null coverage; a workloadRef naming a missing pod resolves to null;
// a native policy reference with no matching policy is omitted.
func TestPodNetworkPolicyCoverageAbsent(t *testing.T) {
	runtime := podNetworkPoliciesRuntime(t)
	ghost := &mqlK8sPod{
		MqlRuntime: runtime,
		Namespace:  plugin.TValue[string]{Data: "team-a", State: plugin.StateIsSet},
		Name:       plugin.TValue[string]{Data: "ghost", State: plugin.StateIsSet},
	}
	coverage := ghost.GetNetworkPolicyCoverage()
	require.NoError(t, coverage.Error)
	assert.Nil(t, coverage.Data)
	assert.True(t, coverage.IsNull())

	stale := &mqlK8sNetworkPolicyCoverage{
		MqlRuntime:            runtime,
		WorkloadRef:           plugin.TValue[string]{Data: "Pod:team-a:ghost", State: plugin.StateIsSet},
		NativeNetworkPolicies: plugin.TValue[[]any]{Data: []any{"NetworkPolicy:team-a:gone", "NetworkPolicy:team-a:default-deny"}, State: plugin.StateIsSet},
	}
	pod := stale.GetPod()
	require.NoError(t, pod.Error)
	assert.True(t, pod.IsNull())
	policies := stale.GetNetworkPolicies()
	require.NoError(t, policies.Error)
	assert.Equal(t, []string{"team-a/default-deny"}, networkPolicyNames(policies.Data))
}

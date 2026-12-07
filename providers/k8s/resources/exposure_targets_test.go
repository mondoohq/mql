// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
)

func exposureRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/exposure_targets.yaml"))
	require.NoError(t, err)

	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn
	return runtime
}

func TestServicePods(t *testing.T) {
	runtime := exposureRuntime(t)

	svc, err := NewResource(runtime, "k8s.service", map[string]*llx.RawData{
		"name":      llx.StringData("web-svc"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	pods := svc.(*mqlK8sService).GetPods()
	require.NoError(t, pods.Error)
	// Selects app=web in prod only — excludes other-1 and the same-labeled pod
	// in the staging namespace.
	assert.Equal(t, []string{"web-1", "web-2"}, mqlResourceNames(t, pods.Data))

	// Selectorless service selects nothing.
	headless, err := NewResource(runtime, "k8s.service", map[string]*llx.RawData{
		"name":      llx.StringData("headless"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	hp := headless.(*mqlK8sService).GetPods()
	require.NoError(t, hp.Error)
	assert.Empty(t, hp.Data)

	// Synthetic: an ExternalName service's selector is ignored, so it has no
	// pods even though app=web matches web-1 and web-2.
	external, err := NewResource(runtime, "k8s.service", map[string]*llx.RawData{
		"name":      llx.StringData("external-db"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	ep := external.(*mqlK8sService).GetPods()
	require.NoError(t, ep.Error)
	assert.Empty(t, ep.Data)
}

func TestPodServices(t *testing.T) {
	runtime := exposureRuntime(t)

	pod, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("web-1"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	svcs := pod.(*mqlK8sPod).GetServices()
	require.NoError(t, svcs.Error)
	// external-db selects app=web too, but is an ExternalName service.
	assert.Equal(t, []string{"web-svc"}, mqlResourceNames(t, svcs.Data))

	// A pod no service selects resolves to no services.
	other, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("other-1"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	os := other.(*mqlK8sPod).GetServices()
	require.NoError(t, os.Error)
	assert.Empty(t, os.Data)
}

func TestIngressPods(t *testing.T) {
	runtime := exposureRuntime(t)

	ing, err := NewResource(runtime, "k8s.ingress", map[string]*llx.RawData{
		"name":      llx.StringData("web-ing"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	pods := ing.(*mqlK8sIngress).GetPods()
	require.NoError(t, pods.Error)
	assert.Equal(t, []string{"web-1", "web-2"}, mqlResourceNames(t, pods.Data))
}

func TestGatewayPods(t *testing.T) {
	runtime := exposureRuntime(t)

	gw, err := NewResource(runtime, "k8s.gateway", map[string]*llx.RawData{
		"name":      llx.StringData("gw"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	pods := gw.(*mqlK8sGateway).GetPods()
	require.NoError(t, pods.Error)
	// HTTPRoute and GRPCRoute both target web-svc; the backing pods dedup.
	assert.Equal(t, []string{"web-1", "web-2"}, mqlResourceNames(t, pods.Data))
}

// Synthetic: no live Gateway API controller was available; the fixture covers
// a route from a namespace the listener does not admit, a route the controller
// rejected, and cross-namespace backends with and without a ReferenceGrant.
func TestGatewayPodsFollowsRouteAttachment(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/gateway_attachment.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	gw, err := NewResource(runtime, "k8s.gateway", map[string]*llx.RawData{
		"name":      llx.StringData("edge"),
		"namespace": llx.StringData("infra"),
	})
	require.NoError(t, err)
	pods := gw.(*mqlK8sGateway).GetPods()
	require.NoError(t, pods.Error)
	// a-web-1 (route from team-a), infra-other-1 (route not accepted) and
	// b-denied-1 (backend without a ReferenceGrant) are not reachable.
	assert.ElementsMatch(t, []string{"a-granted-1", "infra-web-1"}, mqlResourceNames(t, pods.Data))
}

// Synthetic: no live Gateway API controller was available; see the fixture
// header for the routes and why each is or is not attached.
func TestGatewayPodsThroughListenerSet(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/gateway_listenerset_attachment.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	pods := func(name string) []string {
		gw, err := NewResource(runtime, "k8s.gateway", map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("infra"),
		})
		require.NoError(t, err)
		list := gw.(*mqlK8sGateway).GetPods()
		require.NoError(t, list.Error)
		return mqlResourceNames(t, list.Data)
	}
	assert.Equal(t, []string{"a-open-1"}, pods("open"))
	assert.Empty(t, pods("closed"))
}

func TestNetworkExposurePods(t *testing.T) {
	k8sObj, err := NewResource(exposureRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	exps := k8s.GetNetworkExposures()
	require.NoError(t, exps.Error)

	var serviceExposure *mqlK8sNetworkExposure
	for i := range exps.Data {
		e := exps.Data[i].(*mqlK8sNetworkExposure)
		if e.SourceKind.Data == "Service" && e.Name.Data == "web-svc" {
			serviceExposure = e
			break
		}
	}
	require.NotNil(t, serviceExposure, "expected a Service-sourced exposure for web-svc")

	pods := serviceExposure.GetPods()
	require.NoError(t, pods.Error)
	assert.Equal(t, []string{"web-1", "web-2"}, mqlResourceNames(t, pods.Data))
}

// nsName renders a resolved source as namespace/name for comparison.
type nsName interface {
	plugin.Resource
	*mqlK8sService | *mqlK8sIngress | *mqlK8sGateway | *mqlK8sPod |
		*mqlK8sHttproute | *mqlK8sGrpcroute | *mqlK8sTlsroute | *mqlK8sTcproute | *mqlK8sUdproute
}

// recordSource adds accessor -> namespace/name to out when the accessor
// resolved, and asserts it is a proper null otherwise.
func recordSource[T nsName](t *testing.T, out map[string]string, accessor string, v *plugin.TValue[T], key func(T) string) {
	t.Helper()
	require.NoError(t, v.Error, accessor)
	if any(v.Data) == any(T(nil)) {
		assert.True(t, v.IsNull(), "%s must be null, not unset", accessor)
		return
	}
	assert.False(t, v.IsNull(), accessor)
	out[accessor] = key(v.Data)
}

// exposureSources returns the source accessors of an exposure that resolved,
// keyed by accessor name, with the resolved object as namespace/name.
func exposureSources(t *testing.T, e *mqlK8sNetworkExposure) map[string]string {
	t.Helper()
	out := map[string]string{}
	recordSource(t, out, "service", e.GetService(), func(r *mqlK8sService) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "ingress", e.GetIngress(), func(r *mqlK8sIngress) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "gateway", e.GetGateway(), func(r *mqlK8sGateway) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "pod", e.GetPod(), func(r *mqlK8sPod) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "httpRoute", e.GetHttpRoute(), func(r *mqlK8sHttproute) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "grpcRoute", e.GetGrpcRoute(), func(r *mqlK8sGrpcroute) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "tlsRoute", e.GetTlsRoute(), func(r *mqlK8sTlsroute) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "tcpRoute", e.GetTcpRoute(), func(r *mqlK8sTcproute) string { return r.Namespace.Data + "/" + r.Name.Data })
	recordSource(t, out, "udpRoute", e.GetUdpRoute(), func(r *mqlK8sUdproute) string { return r.Namespace.Data + "/" + r.Name.Data })
	return out
}

func networkExposuresOf(t *testing.T, runtime *plugin.Runtime) []any {
	t.Helper()
	k8sObj, err := NewResource(runtime, "k8s", nil)
	require.NoError(t, err)
	exps := k8sObj.(*mqlK8s).GetNetworkExposures()
	require.NoError(t, exps.Error)
	return exps.Data
}

// Synthetic: no live cluster; the fixtures hold a LoadBalancer Service, an
// Ingress, a Gateway with an HTTPRoute and a GRPCRoute, a hostPort pod, and
// one route of each L4 Gateway API kind. Each exposure must resolve only the
// accessor matching its sourceKind, to its own object; every other accessor
// is null.
func TestNetworkExposureSources(t *testing.T) {
	got := map[string]map[string]string{}
	for _, item := range networkExposuresOf(t, exposureRuntime(t)) {
		e := item.(*mqlK8sNetworkExposure)
		got[e.SourceKind.Data+"/"+e.Name.Data] = exposureSources(t, e)
	}

	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/gateway_route_backends.yaml"))
	require.NoError(t, err)
	routeRuntime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
	for _, item := range networkExposuresOf(t, routeRuntime) {
		e := item.(*mqlK8sNetworkExposure)
		got["l4:"+e.SourceKind.Data+"/"+e.Name.Data] = exposureSources(t, e)
	}

	want := map[string]map[string]string{
		"Service/web-svc":       {"service": "prod/web-svc"},
		"Ingress/web-ing":       {"ingress": "prod/web-ing"},
		"Gateway/gw":            {"gateway": "prod/gw"},
		"HTTPRoute/web-route":   {"httpRoute": "prod/web-route"},
		"GRPCRoute/grpc-route":  {"grpcRoute": "prod/grpc-route"},
		"Pod/node-agent-1":      {"pod": "prod/node-agent-1"},
		"l4:TLSRoute/tls-route": {"tlsRoute": "prod/tls-route"},
		"l4:TCPRoute/tcp-route": {"tcpRoute": "prod/tcp-route"},
		"l4:UDPRoute/udp-route": {"udpRoute": "prod/udp-route"},
	}
	for key, sources := range want {
		require.Contains(t, got, key)
		assert.Equal(t, sources, got[key], key)
	}
}

// Synthetic: an exposure whose source object is no longer listed, and one
// from a kind with no modeled resource, leave every accessor null.
func TestNetworkExposureSourcesUnresolved(t *testing.T) {
	runtime := exposureRuntime(t)
	for _, tc := range []struct{ kind, namespace, name string }{
		{"Service", "prod", "deleted-svc"},
		// Same name as the web-svc Service, in another namespace.
		{"Service", "staging", "web-svc"},
		{"Inbound", "prod", "web-svc"},
	} {
		exp, err := CreateResource(runtime, "k8s.networkExposure", networkExposureArgs(networkExposureInput{
			id:         "test:" + tc.kind + ":" + tc.namespace + ":" + tc.name,
			sourceKind: tc.kind,
			sourceRef:  networkSourceRef(tc.kind, tc.namespace, tc.name),
			namespace:  tc.namespace,
			name:       tc.name,
		}))
		require.NoError(t, err)
		assert.Empty(t, exposureSources(t, exp.(*mqlK8sNetworkExposure)), tc.kind+"/"+tc.namespace+"/"+tc.name)
	}
}

// Synthetic: hostname annotation values covering the external-dns list
// syntax; no live cluster.
func TestExternalDNSHostnames(t *testing.T) {
	tests := []struct {
		name        string
		annotations map[string]any
		want        []string
	}{
		{"no annotations", nil, []string{}},
		{"unrelated annotations", map[string]any{"mondoo.com/owner": "team-a"}, []string{}},
		{
			"several names, whitespace, blanks, case, trailing dot, duplicates",
			map[string]any{externalDNSHostnameAnnotation: " b.example.com ,A.example.com,, a.example.com., b.exa mple.com"},
			[]string{"a.example.com", "b.example.com"},
		},
		{
			"internal-hostname is not public",
			map[string]any{"external-dns.kubernetes.io/internal-hostname": "svc.example.com"},
			[]string{},
		},
		{
			"legacy alpha prefix",
			map[string]any{legacyExternalDNSHostnameAnnotation: "old.example.com"},
			[]string{"old.example.com"},
		},
		{
			"current prefix wins over legacy",
			map[string]any{externalDNSHostnameAnnotation: "new.example.com", legacyExternalDNSHostnameAnnotation: "old.example.com"},
			[]string{"new.example.com"},
		},
		{"only separators", map[string]any{externalDNSHostnameAnnotation: " , ,"}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, externalDNSHostnames(tt.annotations))
		})
	}
}

// Synthetic: the exposure fixtures annotate each source kind; no live
// cluster. The Gateway carries a hostname annotation that external-dns does
// not read from Gateways, and grpc-route sets both prefixes.
func TestNetworkExposureDNSNames(t *testing.T) {
	got := map[string][]any{}
	collect := func(prefix string, runtime *plugin.Runtime) {
		for _, item := range networkExposuresOf(t, runtime) {
			e := item.(*mqlK8sNetworkExposure)
			names := e.GetDnsNames()
			require.NoError(t, names.Error)
			require.NotNil(t, names.Data, e.SourceRef.Data)
			got[prefix+e.SourceKind.Data+"/"+e.Name.Data] = names.Data
		}
	}
	collect("", exposureRuntime(t))
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/gateway_route_backends.yaml"))
	require.NoError(t, err)
	collect("l4:", &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn})

	want := map[string][]any{
		"Service/web-svc":       {"shop.example.com", "www.example.com"},
		"Ingress/web-ing":       {"app.example.com"},
		"Gateway/gw":            {},
		"HTTPRoute/web-route":   {"route.example.com"},
		"GRPCRoute/grpc-route":  {"grpc.example.com"},
		"Pod/node-agent-1":      {"agent.example.com"},
		"l4:TLSRoute/tls-route": {"tls.example.com"},
		"l4:TCPRoute/tcp-route": {},
		"l4:UDPRoute/udp-route": {"dns.example.com", "ns.example.com"},
	}
	for key, names := range want {
		require.Contains(t, got, key)
		assert.Equal(t, names, got[key], key)
	}
}

// Synthetic: an exposure whose source object is gone, and an HBN inbound
// exposure, publish no names.
func TestNetworkExposureDNSNamesUnresolved(t *testing.T) {
	runtime := exposureRuntime(t)
	for _, kind := range []string{"Service", "Inbound"} {
		exp, err := CreateResource(runtime, "k8s.networkExposure", networkExposureArgs(networkExposureInput{
			id:         "test:dns:" + kind,
			sourceKind: kind,
			sourceRef:  networkSourceRef(kind, "prod", "deleted"),
			namespace:  "prod",
			name:       "deleted",
		}))
		require.NoError(t, err)
		names := exp.(*mqlK8sNetworkExposure).GetDnsNames()
		require.NoError(t, names.Error)
		assert.Equal(t, []any{}, names.Data, kind)
	}
}

func secretByName(t *testing.T, runtime *plugin.Runtime, name string) *mqlK8sSecret {
	t.Helper()
	s, err := NewResource(runtime, "k8s.secret", map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	return s.(*mqlK8sSecret)
}

func TestSecretHygiene(t *testing.T) {
	runtime := exposureRuntime(t)

	tests := []struct {
		name              string
		serviceAccountTok bool
		imagePull         bool
		unused            bool
	}{
		// mounted by web-1
		{"used-secret", false, false, false},
		// image-pull secret referenced by web-1
		{"pull", false, true, false},
		// no pod and no service account reference it
		{"orphan", false, false, true},
		// referenced only by web-sa, so not orphaned despite no pod use
		{"sa-token", true, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := secretByName(t, runtime, tt.name)

			sat := s.GetIsServiceAccountToken()
			require.NoError(t, sat.Error)
			assert.Equal(t, tt.serviceAccountTok, sat.Data, "isServiceAccountToken")

			ips := s.GetIsImagePullSecret()
			require.NoError(t, ips.Error)
			assert.Equal(t, tt.imagePull, ips.Data, "isImagePullSecret")

			unused := s.GetIsUnused()
			require.NoError(t, unused.Error)
			assert.Equal(t, tt.unused, unused.Data, "isUnused")
		})
	}
}

func TestPodExposures(t *testing.T) {
	runtime := exposureRuntime(t)

	// web-1 sits behind the public web-svc (and the ingress/gateway routing to
	// it), so it must report at least the Service-sourced exposure.
	web, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("web-1"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	exps := web.(*mqlK8sPod).GetExposures()
	require.NoError(t, exps.Error)

	var sawServiceExposure bool
	for i := range exps.Data {
		e := exps.Data[i].(*mqlK8sNetworkExposure)
		if e.SourceKind.Data == "Service" && e.Name.Data == "web-svc" {
			sawServiceExposure = true
		}
	}
	assert.True(t, sawServiceExposure, "web-1 must report the web-svc Service exposure")

	// other-1 is selected by no service, so nothing exposes it.
	other, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("other-1"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	otherExps := other.(*mqlK8sPod).GetExposures()
	require.NoError(t, otherExps.Error)
	assert.Empty(t, otherExps.Data)
}

// requireServiceExposure asserts that the exposure list contains the
// internet-exposed Service exposure for web-svc.
func requireServiceExposure(t *testing.T, exps []any) {
	t.Helper()
	for i := range exps {
		e, ok := exps[i].(*mqlK8sNetworkExposure)
		if !ok {
			continue
		}
		if e.SourceKind.Data == "Service" && e.Name.Data == "web-svc" {
			internet := e.GetInternetExposed()
			require.NoError(t, internet.Error)
			assert.True(t, internet.Data, "web-svc exposure must classify as internet exposed")
			return
		}
	}
	t.Fatalf("expected the web-svc Service exposure, got %d other exposures", len(exps))
}

func TestWorkloadExposures(t *testing.T) {
	runtime := exposureRuntime(t)

	// The deployment backing web-1/web-2 inherits the exposures that route to
	// its pods. This is the edge that lets controller-managed workloads carry
	// the internet exposure their pods serve, since owned pods are not
	// discovered as assets of their own.
	dep, err := NewResource(runtime, "k8s.deployment", map[string]*llx.RawData{
		"name":      llx.StringData("web"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	depExps := dep.(*mqlK8sDeployment).GetExposures()
	require.NoError(t, depExps.Error)
	requireServiceExposure(t, depExps.Data)
	// Its pods and its pod template reach the same exposures; each is listed
	// once.
	ids := map[string]struct{}{}
	for _, e := range depExps.Data {
		id := e.(*mqlK8sNetworkExposure).MqlID()
		_, dup := ids[id]
		assert.False(t, dup, "exposure %s listed twice", id)
		ids[id] = struct{}{}
	}

	// A bare ReplicaSet with the same selector resolves the same exposure.
	rs, err := NewResource(runtime, "k8s.replicaset", map[string]*llx.RawData{
		"name":      llx.StringData("web-rs"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	rsExps := rs.(*mqlK8sReplicaset).GetExposures()
	require.NoError(t, rsExps.Error)
	requireServiceExposure(t, rsExps.Data)

	// A workload whose pods no service selects reports no exposures.
	ds, err := NewResource(runtime, "k8s.daemonset", map[string]*llx.RawData{
		"name":      llx.StringData("other-ds"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	dsExps := ds.(*mqlK8sDaemonset).GetExposures()
	require.NoError(t, dsExps.Error)
	assert.Empty(t, dsExps.Data)

	// Same pod labels in another namespace must not inherit the prod service's
	// exposure: service selection is namespace scoped.
	sts, err := NewResource(runtime, "k8s.statefulset", map[string]*llx.RawData{
		"name":      llx.StringData("web-staging-sts"),
		"namespace": llx.StringData("staging"),
	})
	require.NoError(t, err)
	stsExps := sts.(*mqlK8sStatefulset).GetExposures()
	require.NoError(t, stsExps.Error)
	assert.Empty(t, stsExps.Data)
}

// exposureSourceRefs returns "sourceKind/name" for each exposure, deduplicated
// in order, since one source can produce an exposure per port or address.
func exposureSourceRefs(t *testing.T, exps []any) []string {
	t.Helper()
	out := []string{}
	for i := range exps {
		e, ok := exps[i].(*mqlK8sNetworkExposure)
		require.True(t, ok)
		ref := e.SourceKind.Data + "/" + e.Name.Data
		if !slices.Contains(out, ref) {
			out = append(out, ref)
		}
	}
	return out
}

// Synthetic: a manifest without Pod objects, as in a manifest scan, an
// admission review, or a workload scaled to zero. Workload exposures come from
// the Services selecting the pod template.
func TestWorkloadExposuresWithoutPods(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/workload_exposures_no_pods.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn

	args := func(namespace, name string) map[string]*llx.RawData {
		return map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData(namespace),
		}
	}

	// LoadBalancer Service selecting a subset of the template labels.
	dep, err := NewResource(runtime, "k8s.deployment", args("prod", "web"))
	require.NoError(t, err)
	pods := dep.(*mqlK8sDeployment).GetPods()
	require.NoError(t, pods.Error)
	require.Empty(t, pods.Data)
	depExps := dep.(*mqlK8sDeployment).GetExposures()
	require.NoError(t, depExps.Error)
	require.Equal(t, []string{"Service/web-lb"}, exposureSourceRefs(t, depExps.Data))
	internet := depExps.Data[0].(*mqlK8sNetworkExposure).GetInternetExposed()
	require.NoError(t, internet.Error)
	assert.True(t, internet.Data)

	rc, err := NewResource(runtime, "k8s.replicationcontroller", args("prod", "web-rc"))
	require.NoError(t, err)
	rcExps := rc.(*mqlK8sReplicationcontroller).GetExposures()
	require.NoError(t, rcExps.Error)
	assert.Equal(t, []string{"Service/web-lb"}, exposureSourceRefs(t, rcExps.Data))

	// Ingress routing to a ClusterIP Service.
	ds, err := NewResource(runtime, "k8s.daemonset", args("prod", "api-ds"))
	require.NoError(t, err)
	dsExps := ds.(*mqlK8sDaemonset).GetExposures()
	require.NoError(t, dsExps.Error)
	assert.Equal(t, []string{"Ingress/api-ing"}, exposureSourceRefs(t, dsExps.Data))

	// HTTPRoute on a Gateway routing to a ClusterIP Service: both the
	// Gateway's and the route's exposures reach the workload.
	sts, err := NewResource(runtime, "k8s.statefulset", args("prod", "shop-sts"))
	require.NoError(t, err)
	stsExps := sts.(*mqlK8sStatefulset).GetExposures()
	require.NoError(t, stsExps.Error)
	assert.ElementsMatch(t, []string{"Gateway/gw", "HTTPRoute/shop-route"}, exposureSourceRefs(t, stsExps.Data))

	// An ExternalName Service's selector is ignored.
	rs, err := NewResource(runtime, "k8s.replicaset", args("prod", "ext-rs"))
	require.NoError(t, err)
	rsExps := rs.(*mqlK8sReplicaset).GetExposures()
	require.NoError(t, rsExps.Error)
	assert.Empty(t, rsExps.Data)

	// Service selection is namespace scoped.
	staging, err := NewResource(runtime, "k8s.deployment", args("staging", "web"))
	require.NoError(t, err)
	stagingExps := staging.(*mqlK8sDeployment).GetExposures()
	require.NoError(t, stagingExps.Error)
	assert.Empty(t, stagingExps.Data)
}

// testCertPEM generates a self-signed certificate that expires at notAfter.
func testCertPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    notAfter.Add(-365 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func tlsSecret(certPEM []byte) *mqlK8sSecret {
	s := &mqlK8sSecret{}
	s.obj = &corev1.Secret{
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": certPEM},
	}
	return s
}

func TestSecretCertificateExpiry(t *testing.T) {
	valid := testCertPEM(t, time.Now().Add(90*24*time.Hour))
	expired := testCertPEM(t, time.Now().Add(-1*time.Hour))

	t.Run("valid certificate", func(t *testing.T) {
		s := tlsSecret(valid)
		he, err := s.hasExpiredCertificate()
		require.NoError(t, err)
		assert.False(t, he)

		exp, err := s.certificateExpiry()
		require.NoError(t, err)
		require.NotNil(t, exp)
		assert.True(t, exp.After(time.Now()))
	})

	t.Run("expired certificate", func(t *testing.T) {
		s := tlsSecret(expired)
		he, err := s.hasExpiredCertificate()
		require.NoError(t, err)
		assert.True(t, he)
	})

	t.Run("chain reports earliest expiry and any expired", func(t *testing.T) {
		chain := append(append([]byte{}, valid...), expired...)
		s := tlsSecret(chain)

		he, err := s.hasExpiredCertificate()
		require.NoError(t, err)
		assert.True(t, he, "a chain with one expired cert is expired")

		exp, err := s.certificateExpiry()
		require.NoError(t, err)
		require.NotNil(t, exp)
		assert.True(t, exp.Before(time.Now()), "earliest expiry is the already-expired cert")
	})

	t.Run("non-TLS secret has no certificates", func(t *testing.T) {
		s := &mqlK8sSecret{}
		s.obj = &corev1.Secret{
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"key": []byte("value")},
		}
		he, err := s.hasExpiredCertificate()
		require.NoError(t, err)
		assert.False(t, he)

		exp, err := s.certificateExpiry()
		require.NoError(t, err)
		assert.Nil(t, exp)
	})
}

// pod.exposures and the workload accessors read a reverse index built once
// per cluster. For every pod, it must list exactly the exposures whose own
// pods include that pod, in the cluster's exposure order.
func TestPodExposuresAgreeWithExposurePods(t *testing.T) {
	runtime := exposureRuntime(t)
	cluster, err := k8sCluster(runtime)
	require.NoError(t, err)
	exps := cluster.GetNetworkExposures()
	require.NoError(t, exps.Error)
	pods := cluster.GetPods()
	require.NoError(t, pods.Error)
	require.NotEmpty(t, exps.Data)

	for _, p := range pods.Data {
		pod := p.(*mqlK8sPod)
		want := []any{}
		for _, e := range exps.Data {
			expPods := e.(*mqlK8sNetworkExposure).GetPods()
			require.NoError(t, expPods.Error)
			for _, ep := range expPods.Data {
				if ep.(*mqlK8sPod).MqlID() == pod.MqlID() {
					want = append(want, e)
					break
				}
			}
		}
		got := pod.GetExposures()
		require.NoError(t, got.Error)
		assert.Equal(t, want, got.Data, "exposures of pod %s/%s", pod.Namespace.Data, pod.Name.Data)
	}
}

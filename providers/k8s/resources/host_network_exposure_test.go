// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
)

func coverageRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/network_exposure_coverage.yaml"))
	require.NoError(t, err)

	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn
	return runtime
}

func exposureBySourceRef(t *testing.T, k8s *mqlK8s) map[string]*mqlK8sNetworkExposure {
	t.Helper()
	exps := k8s.GetNetworkExposures()
	require.NoError(t, exps.Error)
	out := map[string]*mqlK8sNetworkExposure{}
	for i := range exps.Data {
		e := exps.Data[i].(*mqlK8sNetworkExposure)
		out[e.SourceRef.Data] = e
	}
	return out
}

// TestNetworkExposureCoverage is the completeness guard: every modeled ingress
// vector must produce a network exposure record. If a future change drops a
// vector (or a new exposure-capable field is added without wiring it in), the
// missing sourceRef makes this fail.
func TestNetworkExposureCoverage(t *testing.T) {
	k8sObj, err := NewResource(coverageRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	byRef := exposureBySourceRef(t, k8s)

	for _, ref := range []string{
		"Service:prod:lb-svc",       // LoadBalancer
		"Service:prod:np-svc",       // NodePort
		"Service:prod:eip-svc",      // ClusterIP externalIPs
		"Ingress:prod:ing",          // Ingress
		"Gateway:prod:gw",           // Gateway
		"Pod:prod:hostport-pub",     // hostPort
		"Pod:prod:hostnet-pub",      // hostNetwork
		"Pod:prod:hostport-priv",    // hostPort, private node
		"Pod:prod:hostport-unsched", // hostPort, unscheduled
	} {
		assert.Contains(t, byRef, ref, "ingress vector not covered by networkExposures()")
	}

	// An ordinary pod is not an exposure source.
	assert.NotContains(t, byRef, "Pod:prod:normal")
}

func TestHostExposureClassification(t *testing.T) {
	k8sObj, err := NewResource(coverageRuntime(t), "k8s", nil)
	require.NoError(t, err)
	byRef := exposureBySourceRef(t, k8sObj.(*mqlK8s))

	t.Run("hostPort on public node is internet-exposed", func(t *testing.T) {
		e := byRef["Pod:prod:hostport-pub"]
		require.NotNil(t, e)
		assert.Equal(t, "Pod", e.SourceKind.Data)
		assert.True(t, e.InternetExposed.Data)
		assert.Equal(t, "hostPortPublicNode", e.ExposureReason.Data)
		assert.Contains(t, e.Addresses.Data, "8.8.8.8")
		assert.Equal(t, "high", e.Confidence.Data)
	})

	t.Run("hostNetwork on public node exposes container ports", func(t *testing.T) {
		e := byRef["Pod:prod:hostnet-pub"]
		require.NotNil(t, e)
		assert.True(t, e.InternetExposed.Data)
		assert.Equal(t, "hostNetworkPublicNode", e.ExposureReason.Data)
	})

	t.Run("hostPort on private node is not internet-exposed", func(t *testing.T) {
		e := byRef["Pod:prod:hostport-priv"]
		require.NotNil(t, e)
		assert.False(t, e.InternetExposed.Data)
		assert.Equal(t, "hostPortPrivateNode", e.ExposureReason.Data)
		assert.Contains(t, e.Addresses.Data, "10.0.0.6")
	})

	t.Run("unscheduled hostPort pod has unknown node", func(t *testing.T) {
		e := byRef["Pod:prod:hostport-unsched"]
		require.NotNil(t, e)
		assert.False(t, e.InternetExposed.Data)
		assert.Equal(t, "hostPortNodeUnknown", e.ExposureReason.Data)
		assert.Equal(t, "medium", e.Confidence.Data)
		// An unknown node must not be misreported as internalOnly.
		assert.Equal(t, []any{"unknown"}, e.NetworkClassifications.Data)
	})
}

func TestHostExposureRoundTrip(t *testing.T) {
	k8sObj, err := NewResource(coverageRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)
	byRef := exposureBySourceRef(t, k8s)

	// networkExposure.pods on a Pod-sourced exposure resolves to the pod itself.
	e := byRef["Pod:prod:hostport-pub"]
	require.NotNil(t, e)
	pods := e.GetPods()
	require.NoError(t, pods.Error)
	assert.Equal(t, []string{"hostport-pub"}, mqlResourceNames(t, pods.Data))

	// pod.exposures reports the host exposure (the inverse direction).
	pod, err := NewResource(k8s.MqlRuntime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("hostport-pub"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	podExps := pod.(*mqlK8sPod).GetExposures()
	require.NoError(t, podExps.Error)
	var sawHostExposure bool
	for i := range podExps.Data {
		if podExps.Data[i].(*mqlK8sNetworkExposure).SourceRef.Data == "Pod:prod:hostport-pub" {
			sawHostExposure = true
		}
	}
	assert.True(t, sawHostExposure, "pod.exposures must include the pod's own host exposure")
}

func TestEscapesNetworkPolicy(t *testing.T) {
	runtime := coverageRuntime(t)

	cases := map[string]bool{
		"hostnet-pub":  true,  // host network -> NetworkPolicy does not apply
		"hostport-pub": false, // hostPort alone does not exempt the pod
		"normal":       false,
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			pod, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
				"name":      llx.StringData(name),
				"namespace": llx.StringData("prod"),
			})
			require.NoError(t, err)
			esc := pod.(*mqlK8sPod).GetEscapesNetworkPolicy()
			require.NoError(t, esc.Error)
			assert.Equal(t, want, esc.Data)
		})
	}
}

// --- Unit tests for the host-exposure helpers (no manifest plumbing) ---

func TestHostExposurePorts(t *testing.T) {
	t.Run("only explicit hostPorts when not host-networked", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Containers: []corev1.Container{{
				Ports: []corev1.ContainerPort{
					{ContainerPort: 8080, HostPort: 8080, Protocol: corev1.ProtocolTCP},
					{ContainerPort: 9090}, // no hostPort -> ignored
				},
			}},
			InitContainers: []corev1.Container{{
				Ports: []corev1.ContainerPort{{ContainerPort: 7070, HostPort: 7070}},
			}},
		}
		ports, protocols, hasHostPort := hostExposurePorts(spec)
		assert.True(t, hasHostPort)
		assert.Len(t, ports, 2, "both explicit hostPorts (container + init) are included")
		assert.Equal(t, []string{"TCP"}, protocols, "missing protocol defaults to TCP")
	})

	t.Run("hostNetwork promotes every containerPort", func(t *testing.T) {
		spec := &corev1.PodSpec{
			HostNetwork: true,
			Containers: []corev1.Container{{
				Ports: []corev1.ContainerPort{
					{ContainerPort: 9090, Protocol: corev1.ProtocolUDP},
				},
			}},
		}
		ports, protocols, hasHostPort := hostExposurePorts(spec)
		assert.False(t, hasHostPort, "containerPort promotion is not an explicit hostPort")
		assert.Len(t, ports, 1)
		assert.Equal(t, []string{"UDP"}, protocols)
	})
}

func TestPodHostExposureArgs(t *testing.T) {
	pubNodes := nodeAddresses{byName: map[string][]string{"pub": {"203.0.113.5"}}}

	t.Run("plain pod produces no exposure", func(t *testing.T) {
		pod := &corev1.Pod{Spec: corev1.PodSpec{
			NodeName:   "pub",
			Containers: []corev1.Container{{Ports: []corev1.ContainerPort{{ContainerPort: 80}}}},
		}}
		assert.Nil(t, podHostExposureArgs(pod, pubNodes))
	})

	t.Run("hostNetwork pod with no declared ports is still exposed", func(t *testing.T) {
		pod := &corev1.Pod{Spec: corev1.PodSpec{HostNetwork: true, NodeName: "pub"}}
		args := podHostExposureArgs(pod, pubNodes)
		require.Len(t, args, 1)
		assert.Equal(t, "hostNetworkPublicNode", args[0]["exposureReason"].Value)
		assert.Equal(t, true, args[0]["internetExposed"].Value)
	})
}

func TestPodHostExposureArgsLoopback(t *testing.T) {
	// Measured: k3s v1.37.4+k3s1, 2026-12-23. A pod with hostPort 8099 on
	// hostIP 127.0.0.1 was reported on the node's address. The public node and
	// the other hostIPs are synthetic.
	pubNodes := nodeAddresses{byName: map[string][]string{"pub": {"34.117.59.81"}}}
	reason := func(hostNetwork bool, hostIPs ...string) (string, any, any) {
		spec := corev1.PodSpec{NodeName: "pub", HostNetwork: hostNetwork, Containers: []corev1.Container{{}}}
		for i, ip := range hostIPs {
			spec.Containers[0].Ports = append(spec.Containers[0].Ports, corev1.ContainerPort{ContainerPort: 80, HostPort: int32(8099 + i), HostIP: ip})
		}
		args := podHostExposureArgs(&corev1.Pod{Spec: spec}, pubNodes)
		require.Len(t, args, 1)
		return args[0]["exposureReason"].Value.(string), args[0]["internetExposed"].Value, args[0]["addresses"].Value
	}

	got, exposed, addresses := reason(false, "127.0.0.1", "::1")
	assert.Equal(t, "hostPortLoopback", got)
	assert.Equal(t, false, exposed)
	assert.Equal(t, []any{"127.0.0.1", "::1"}, addresses)

	got, exposed, _ = reason(false, "127.0.0.1", "")
	assert.Equal(t, "hostPortPublicNode", got, "one port on every address")
	assert.Equal(t, true, exposed)

	got, _, _ = reason(true, "127.0.0.1")
	assert.Equal(t, "hostNetworkPublicNode", got, "host network ignores hostIP")
}

func nodeNames(t *testing.T, items []any) []string {
	t.Helper()
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.(*mqlK8sNode).Name.Data)
	}
	return out
}

// Synthetic: fixture network_exposure_coverage.yaml, no live cluster.
func TestNetworkExposureNodes(t *testing.T) {
	k8sObj, err := NewResource(coverageRuntime(t), "k8s", nil)
	require.NoError(t, err)
	byRef := exposureBySourceRef(t, k8sObj.(*mqlK8s))

	for _, tc := range []struct {
		ref    string
		reason string
		nodes  []string
	}{
		// Published on every public node, never on the private one.
		{"Service:prod:np-svc", "nodePortPublicNode", []string{"node-pub", "node-pub-dns"}},
		// A private load balancer whose NodePorts are open on the public nodes.
		{"Service:prod:lb-internal-svc", "nodePortPublicNode", []string{"node-pub", "node-pub-dns"}},
		// The public load balancer address is what makes it public, not a node.
		{"Service:prod:lb-svc", "publicLoadBalancerAddress", []string{}},
		{"Service:prod:eip-svc", "externalIP", []string{}},
		{"Ingress:prod:ing", "publicIngressAddress", []string{}},
		// Host exposures are published on the pod's own node, public or not.
		{"Pod:prod:hostport-pub", "hostPortPublicNode", []string{"node-pub"}},
		{"Pod:prod:hostnet-pub", "hostNetworkPublicNode", []string{"node-pub"}},
		{"Pod:prod:hostport-priv", "hostPortPrivateNode", []string{"node-priv"}},
		{"Pod:prod:hostport-unsched", "hostPortNodeUnknown", []string{}},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			e := byRef[tc.ref]
			require.NotNil(t, e)
			require.Equal(t, tc.reason, e.ExposureReason.Data)
			nodes := e.GetNodes()
			require.NoError(t, nodes.Error)
			assert.Equal(t, tc.nodes, nodeNames(t, nodes.Data))
		})
	}
}

// Synthetic: fixture network_exposure_coverage.yaml, no live cluster.
func TestNodeExposures(t *testing.T) {
	runtime := coverageRuntime(t)
	_, err := NewResource(runtime, "k8s", nil)
	require.NoError(t, err)

	for _, tc := range []struct {
		node string
		refs []string
	}{
		{"node-pub", []string{"Service:prod:lb-internal-svc", "Service:prod:np-svc", "Pod:prod:hostport-pub", "Pod:prod:hostnet-pub"}},
		{"node-pub-dns", []string{"Service:prod:lb-internal-svc", "Service:prod:np-svc"}},
		{"node-priv", []string{"Pod:prod:hostport-priv"}},
	} {
		t.Run(tc.node, func(t *testing.T) {
			node, err := NewResource(runtime, "k8s.node", map[string]*llx.RawData{"name": llx.StringData(tc.node)})
			require.NoError(t, err)
			exps := node.(*mqlK8sNode).GetExposures()
			require.NoError(t, exps.Error)
			refs := []string{}
			for _, e := range exps.Data {
				refs = append(refs, e.(*mqlK8sNetworkExposure).SourceRef.Data)
			}
			assert.ElementsMatch(t, tc.refs, refs)
		})
	}
}

func TestExposureNodeSourceFor(t *testing.T) {
	for _, tc := range []struct {
		kind, reason string
		want         exposureNodeSource
	}{
		{"Service", "nodePortPublicNode", exposureNodesPublic},
		{"Service", "nodePortPublicExternalIP", exposureNodesNone},
		{"Service", "nodePortNoPublicNodeObserved", exposureNodesNone},
		{"Service", "publicLoadBalancerAddress", exposureNodesNone},
		{"Pod", "hostNetworkPublicNode", exposureNodesPod},
		{"Pod", "hostPortPrivateNode", exposureNodesPod},
		{"Pod", "hostPortNodeUnknown", exposureNodesNone},
		{"Pod", "hostPortLoopback", exposureNodesPod},
		// The reason alone is not enough: only Services and Pods use node addresses.
		{"Ingress", "nodePortPublicNode", exposureNodesNone},
	} {
		assert.Equal(t, tc.want, exposureNodeSourceFor(tc.kind, tc.reason), "%s/%s", tc.kind, tc.reason)
	}
}

// refusedNodesConnection is a connection to an API server that refuses to list
// nodes: with structured errors on the list is a Forbidden error, otherwise it
// is empty.
type refusedNodesConnection struct {
	shared.Connection
}

func (c refusedNodesConnection) Resources(kind, name, namespace string) (*shared.ResourceResult, error) {
	res, err := c.Connection.Resources(kind, name, namespace)
	if err != nil || res.ResourceType.Resource.Name != "nodes" {
		return res, err
	}
	if plugin.StructuredErrors() {
		return nil, c.ListRefusal("nodes")
	}
	res.Resources = nil
	return res, nil
}

func (c refusedNodesConnection) ListRefusal(kind string) error {
	if kind != "nodes" {
		return nil
	}
	return llx.Forbidden(errors.New("nodes is forbidden"))
}

func TestNetworkExposuresWithoutNodeAccess(t *testing.T) {
	for _, structured := range []bool{false, true} {
		t.Run(fmt.Sprintf("structured errors %v", structured), func(t *testing.T) {
			setStructuredErrors(t, structured)
			runtime := coverageRuntime(t)
			runtime.Connection = refusedNodesConnection{runtime.Connection.(shared.Connection)}
			k8sObj, err := NewResource(runtime, "k8s", nil)
			require.NoError(t, err)
			byRef := exposureBySourceRef(t, k8sObj.(*mqlK8s))

			for ref, reason := range map[string]string{
				"Service:prod:np-svc":          "nodePortNodesUnknown",
				"Service:prod:lb-internal-svc": "nodePortNodesUnknown",
				"Pod:prod:hostport-pub":        "hostPortNodesUnknown",
				"Pod:prod:hostnet-pub":         "hostNetworkNodesUnknown",
			} {
				e := byRef[ref]
				require.NotNil(t, e, ref)
				assert.Equal(t, reason, e.ExposureReason.Data, ref)
				assert.True(t, e.InternetExposed.IsNull(), "%s: exposure depends on nodes that were not read", ref)
				assert.Contains(t, e.NetworkClassifications.Data, "unknown", ref)

				nodes := e.GetNodes()
				if structured {
					assert.ErrorIs(t, nodes.Error, llx.ErrForbidden, ref)
				} else {
					require.NoError(t, nodes.Error, ref)
					assert.True(t, nodes.IsNull(), ref)
				}
			}

			// Exposures that do not depend on nodes keep their answer.
			for ref, reason := range map[string]string{
				"Service:prod:lb-svc":       "publicLoadBalancerAddress",
				"Service:prod:eip-svc":      "externalIP",
				"Ingress:prod:ing":          "publicIngressAddress",
				"Pod:prod:hostport-unsched": "hostPortNodeUnknown",
			} {
				e := byRef[ref]
				require.NotNil(t, e, ref)
				assert.Equal(t, reason, e.ExposureReason.Data, ref)
				assert.False(t, e.InternetExposed.IsNull(), ref)
			}

			svc, err := NewResource(runtime, "k8s.service", map[string]*llx.RawData{
				"name": llx.StringData("np-svc"), "namespace": llx.StringData("prod"),
			})
			require.NoError(t, err)
			own := svc.(*mqlK8sService).GetNetworkExposures()
			require.NoError(t, own.Error)
			require.Len(t, own.Data, 1)
			assert.Equal(t, "nodePortNodesUnknown", own.Data[0].(*mqlK8sNetworkExposure).ExposureReason.Data)
		})
	}
}

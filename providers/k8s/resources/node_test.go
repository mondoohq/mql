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
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNodeAddressesKeepEveryAddressOfOneType(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	node := &mqlK8sNode{MqlRuntime: runtime}
	// Synthetic: a dual-stack node reports one InternalIP per IP family, in
	// the order of its configured families; the single-stack minikube cluster
	// used for verification shows one InternalIP only.
	node.obj = &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{UID: "node-uid"},
		Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: "10.0.0.5"},
			{Type: corev1.NodeInternalIP, Address: "fd00::5"},
			{Type: corev1.NodeHostName, Address: "node-1"},
		}},
	}

	addrs, err := node.addresses()
	require.NoError(t, err)
	require.Len(t, addrs, 3)

	got := make([]string, 0, len(addrs))
	for _, a := range addrs {
		na := a.(*mqlK8sNodeAddress)
		got = append(got, na.GetType().Data+" "+na.GetAddress().Data)
	}
	assert.Equal(t, []string{"InternalIP 10.0.0.5", "InternalIP fd00::5", "Hostname node-1"}, got)
}

func nodeTestPod(namespace, name, nodeName string) *mqlK8sPod {
	p := &mqlK8sPod{}
	p.obj = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       corev1.PodSpec{NodeName: nodeName},
	}
	p.Name = plugin.TValue[string]{Data: name, State: plugin.StateIsSet}
	p.Namespace = plugin.TValue[string]{Data: namespace, State: plugin.StateIsSet}
	return p
}

func podNames(pods []any) []string {
	out := make([]string, 0, len(pods))
	for _, p := range pods {
		pod := p.(*mqlK8sPod)
		out = append(out, pod.Namespace.Data+"/"+pod.Name.Data)
	}
	return out
}

func TestPodsByNodeName(t *testing.T) {
	// Synthetic: two nodes, pods across namespaces, one pending pod with no
	// node assigned; no target showed this exact mix.
	k8s := &mqlK8s{}
	k8s.Pods = plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{
		nodeTestPod("kube-system", "kube-proxy-a", "node-a"),
		nodeTestPod("default", "web", "node-a"),
		nodeTestPod("default", "db", "node-b"),
		nodeTestPod("default", "pending", ""),
	}}

	index, err := k8s.podsByNodeName()
	require.NoError(t, err)

	assert.ElementsMatch(t, []string{"kube-system/kube-proxy-a", "default/web"}, podNames(index["node-a"]))
	assert.ElementsMatch(t, []string{"default/db"}, podNames(index["node-b"]))
	assert.NotContains(t, index, "", "unscheduled pods must not be grouped under an empty node name")
	assert.Len(t, index, 2)
}

func TestCSIVolumeKey(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   string
		wantOk bool
	}{
		// Synthetic: unique names in the format pkg/volume/csi builds; no live
		// cluster was available for these cases.
		{"csi", "kubernetes.io/csi/ebs.csi.aws.com^vol-0aaa", "ebs.csi.aws.com^vol-0aaa", true},
		{"handle with slashes and caret", "kubernetes.io/csi/pd.csi.storage.gke.io^projects/p/disks/a^b", "pd.csi.storage.gke.io^projects/p/disks/a^b", true},
		{"in-tree plugin", "kubernetes.io/aws-ebs/aws://us-east-1a/vol-0intree", "", false},
		{"no separator", "kubernetes.io/csi/ebs.csi.aws.com", "", false},
		{"empty handle", "kubernetes.io/csi/ebs.csi.aws.com^", "", false},
		{"empty driver", "kubernetes.io/csi/^vol-0aaa", "", false},
		{"empty", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := csiVolumeKey(tc.in)
			assert.Equal(t, tc.wantOk, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func nodeAttachmentsNode(t *testing.T, name string) *mqlK8sNode {
	t.Helper()
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/node_attachments.yaml"),
		map[string]string{shared.OPTION_NAMESPACE: ""})
	obj, err := NewResource(runtime, "k8s.node", map[string]*llx.RawData{"name": llx.StringData(name)})
	require.NoError(t, err)
	return obj.(*mqlK8sNode)
}

func TestNodePersistentVolumes(t *testing.T) {
	// Synthetic: testdata/node_attachments.yaml. node-a has an attached CSI
	// volume with a PV, an attached CSI volume with no PV, an attached in-tree
	// volume, and an in-use CSI volume on another driver with a PV.
	node := nodeAttachmentsNode(t, "node-a")
	pvs := node.GetPersistentVolumes()
	require.NoError(t, pvs.Error)
	assert.Equal(t, []string{"pv-attached", "pv-in-use"}, mqlResourceNames(t, pvs.Data),
		"CSI volumes match on driver and handle, each once (names sorted); in-tree and unmatched entries are skipped")

	// Synthetic: node-b reports no volumes.
	empty := nodeAttachmentsNode(t, "node-b").GetPersistentVolumes()
	require.NoError(t, empty.Error)
	require.NotNil(t, empty.Data)
	assert.Empty(t, empty.Data)
}

func TestNodeResourceSlices(t *testing.T) {
	// Synthetic: testdata/node_attachments.yaml has a slice for node-a, one for
	// node-b and an all-nodes slice.
	a := nodeAttachmentsNode(t, "node-a").GetResourceSlices()
	require.NoError(t, a.Error)
	assert.Equal(t, []string{"node-a-gpu"}, mqlResourceNames(t, a.Data))

	b := nodeAttachmentsNode(t, "node-b").GetResourceSlices()
	require.NoError(t, b.Error)
	assert.Equal(t, []string{"node-b-gpu"}, mqlResourceNames(t, b.Data))
}

func TestNodeLease(t *testing.T) {
	// Synthetic: testdata/node_attachments.yaml has a kube-node-lease Lease for
	// node-a, and a Lease named node-b in another namespace.
	a := nodeAttachmentsNode(t, "node-a").GetLease()
	require.NoError(t, a.Error)
	require.NotNil(t, a.Data)
	assert.Equal(t, "kube-node-lease", a.Data.Namespace.Data)
	assert.Equal(t, "node-a", a.Data.Name.Data)

	b := nodeAttachmentsNode(t, "node-b").GetLease()
	require.NoError(t, b.Error)
	assert.Nil(t, b.Data, "a Lease outside kube-node-lease is not the node's heartbeat")
	assert.NotZero(t, b.State&plugin.StateIsNull)
}

func TestNodeManifest(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	node := &mqlK8sNode{MqlRuntime: runtime}
	// Synthetic: the shape of a Node as the API server returns it, with the
	// status.capacity and status.allocatable values from the issue.
	node.obj = &corev1.Node{
		TypeMeta:   metav1.TypeMeta{Kind: "Node", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{Name: "node-1", UID: "node-uid", Labels: map[string]string{"kubernetes.io/os": "linux"}},
		Spec:       corev1.NodeSpec{PodCIDR: "10.244.0.0/24"},
		Status: corev1.NodeStatus{
			Capacity: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("4"),
				corev1.ResourceMemory: resource.MustParse("15358216Ki"),
			},
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("3920m"),
				corev1.ResourceMemory: resource.MustParse("13604896Ki"),
			},
			NodeInfo: corev1.NodeSystemInfo{KubeletVersion: "v1.30.2"},
		},
	}

	m, err := node.manifest()
	require.NoError(t, err)
	assert.Equal(t, "Node", m["kind"])
	assert.Equal(t, "v1", m["apiVersion"])

	md := m["metadata"].(map[string]any)
	assert.Equal(t, "node-1", md["name"])
	assert.Equal(t, map[string]any{"kubernetes.io/os": "linux"}, md["labels"])

	assert.Equal(t, "10.244.0.0/24", m["spec"].(map[string]any)["podCIDR"])

	status := m["status"].(map[string]any)
	assert.Equal(t, map[string]any{"cpu": "4", "memory": "15358216Ki"}, status["capacity"])
	assert.Equal(t, map[string]any{"cpu": "3920m", "memory": "13604896Ki"}, status["allocatable"])
	assert.Equal(t, "v1.30.2", status["nodeInfo"].(map[string]any)["kubeletVersion"])
}

// TestNodeSupportsCgroupNamespaces checks that the field reads the
// cgroupNamespaces handler feature, not a sibling feature.
// Synthetic: handler features shaped like a Kubernetes 1.38 kubelet's; no
// cluster showed this.
func TestNodeSupportsCgroupNamespaces(t *testing.T) {
	node := func(f *corev1.NodeRuntimeHandlerFeatures) *mqlK8sNode {
		n := &mqlK8sNode{}
		n.obj = &corev1.Node{Status: corev1.NodeStatus{RuntimeHandlers: []corev1.NodeRuntimeHandler{{Name: "runc", Features: f}}}}
		return n
	}

	n := node(&corev1.NodeRuntimeHandlerFeatures{UserNamespaces: new(true), CgroupNamespaces: new(false)})
	got, err := n.supportsCgroupNamespaces()
	require.NoError(t, err)
	assert.False(t, got)

	n = node(&corev1.NodeRuntimeHandlerFeatures{CgroupNamespaces: new(true)})
	got, err = n.supportsCgroupNamespaces()
	require.NoError(t, err)
	assert.True(t, got)

	n = node(&corev1.NodeRuntimeHandlerFeatures{UserNamespaces: new(true)})
	_, err = n.supportsCgroupNamespaces()
	require.NoError(t, err)
	assert.NotZero(t, n.SupportsCgroupNamespaces.State&plugin.StateIsNull, "unreported feature is null")
}

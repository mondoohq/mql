// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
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

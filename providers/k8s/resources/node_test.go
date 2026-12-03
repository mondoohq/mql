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

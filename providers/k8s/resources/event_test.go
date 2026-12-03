// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestEventRefersTo(t *testing.T) {
	tests := []struct {
		name  string
		ref   corev1.ObjectReference
		kind  string
		group string
		want  bool
	}{
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03: kubelet event on a pod.
		{"core pod", corev1.ObjectReference{Kind: "Pod", APIVersion: "v1", Name: "web"}, "Pod", "", true},
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03: replicaset-controller event.
		{"apps replicaset", corev1.ObjectReference{Kind: "ReplicaSet", APIVersion: "apps/v1", Name: "web-5d4"}, "ReplicaSet", "apps", true},
		// Synthetic: a CRD that reuses a built-in kind name in its own group must not resolve to the built-in.
		{"same kind other group", corev1.ObjectReference{Kind: "Pod", APIVersion: "example.com/v1", Name: "web"}, "Pod", "", false},
		{"other kind", corev1.ObjectReference{Kind: "Node", APIVersion: "v1", Name: "web"}, "Pod", "", false},
		// Synthetic: a reference without an apiVersion is matched on kind.
		{"no apiVersion", corev1.ObjectReference{Kind: "Node", Name: "n1"}, "Node", "", true},
		{"no name", corev1.ObjectReference{Kind: "Pod", APIVersion: "v1"}, "Pod", "", false},
		{"malformed apiVersion", corev1.ObjectReference{Kind: "Pod", APIVersion: "a/b/c", Name: "web"}, "Pod", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, eventRefersTo(tt.ref, tt.kind, tt.group))
		})
	}
}

func testPod(namespace, name, uid string) *mqlK8sPod {
	return &mqlK8sPod{
		Namespace: plugin.TValue[string]{Data: namespace, State: plugin.StateIsSet},
		Name:      plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		Uid:       plugin.TValue[string]{Data: uid, State: plugin.StateIsSet},
	}
}

func TestFindReferencedObject(t *testing.T) {
	podNs := func(p *mqlK8sPod) string { return p.Namespace.Data }
	a := testPod("prod", "web", "uid-a")
	b := testPod("dev", "web", "uid-b")
	items := []any{a, b}

	// Synthetic: two pods share a name in different namespaces.
	got := findReferencedObject(items, corev1.ObjectReference{Kind: "Pod", Namespace: "dev", Name: "web", UID: "uid-b"}, podNs, true)
	assert.Same(t, b, got)

	// Synthetic: the event names a deleted pod whose name a newer pod reused.
	got = findReferencedObject(items, corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "web", UID: "uid-old"}, podNs, true)
	assert.Nil(t, got)

	// Synthetic: no UID on the reference falls back to namespace and name.
	got = findReferencedObject(items, corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "web"}, podNs, true)
	assert.Same(t, a, got)

	got = findReferencedObject(items, corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "gone"}, podNs, true)
	assert.Nil(t, got)
}

func TestFindReferencedNodeIgnoresUID(t *testing.T) {
	node := &mqlK8sNode{
		Name: plugin.TValue[string]{Data: "minikube", State: plugin.StateIsSet},
		Uid:  plugin.TValue[string]{Data: "0b6f7c8e-real-uid", State: plugin.StateIsSet},
	}
	// Synthetic: the kubelet builds its node reference with the node name in
	// the uid field (pkg/kubelet nodeRef); no node event was live on the test
	// cluster to measure.
	ref := corev1.ObjectReference{Kind: "Node", Name: "minikube", UID: "minikube"}
	got := findReferencedObject[*mqlK8sNode]([]any{node}, ref, nil, false)
	assert.Same(t, node, got)
}

func TestEventOptionalTime(t *testing.T) {
	assert.Nil(t, optionalTime(time.Time{}))
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	got := optionalTime(now)
	require.NotNil(t, got)
	assert.Equal(t, now, *got)
}

func TestEventSeries(t *testing.T) {
	d, err := eventSeries(nil)
	require.NoError(t, err)
	assert.Nil(t, d.Value)

	// Measured: minikube, Kubernetes v1.37.0, 2026-12-03: an event written
	// through events.k8s.io/v1 with a series, read back through core/v1.
	seen := time.Date(2026, 12, 3, 17, 35, 0, 0, time.UTC)
	d, err = eventSeries(&corev1.EventSeries{Count: 4, LastObservedTime: metav1.NewMicroTime(seen)})
	require.NoError(t, err)
	m := d.Value.(map[string]any)
	assert.Equal(t, float64(4), m["count"])
	assert.Equal(t, "2026-12-03T17:35:00.000000Z", m["lastObservedTime"])
}

func TestEventObjectReference(t *testing.T) {
	d, err := eventObjectReference(nil)
	require.NoError(t, err)
	assert.Nil(t, d.Value)

	d, err = eventObjectReference(&corev1.ObjectReference{Kind: "Pod", Namespace: "ns", Name: "p", APIVersion: "v1"})
	require.NoError(t, err)
	m := d.Value.(map[string]any)
	assert.Equal(t, "Pod", m["kind"])
	assert.Equal(t, "p", m["name"])
	assert.Equal(t, "v1", m["apiVersion"])
}

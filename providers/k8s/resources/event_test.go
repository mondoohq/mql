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

func testEvent(ref corev1.ObjectReference) *mqlK8sEvent {
	ev := &mqlK8sEvent{}
	ev.obj = &corev1.Event{InvolvedObject: ref}
	return ev
}

func TestEventsAbout(t *testing.T) {
	// Synthetic: kubelet BackOff on the current pod, which carries its uid.
	current := testEvent(corev1.ObjectReference{APIVersion: "v1", Kind: "Pod", Namespace: "prod", Name: "web", UID: "uid-web"})
	// Synthetic: an event about an earlier pod of the same name.
	earlier := testEvent(corev1.ObjectReference{APIVersion: "v1", Kind: "Pod", Namespace: "prod", Name: "web", UID: "uid-old"})
	// Synthetic: a manifest event without uid.
	noUID := testEvent(corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "web"})
	otherNs := testEvent(corev1.ObjectReference{APIVersion: "v1", Kind: "Pod", Namespace: "dev", Name: "web"})
	// Synthetic: a CRD kind named Pod in another group.
	otherGroup := testEvent(corev1.ObjectReference{APIVersion: "example.com/v1", Kind: "Pod", Namespace: "prod", Name: "web"})
	deploy := testEvent(corev1.ObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "prod", Name: "web", UID: "uid-d"})
	idx := indexEvents([]any{current, earlier, noUID, otherNs, otherGroup, deploy})

	pod := namespacedEventObject("Pod", "", "prod", "web", "uid-web")
	got := eventsAbout(idx, pod)
	require.Len(t, got, 2)
	assert.Same(t, current, got[0])
	assert.Same(t, noUID, got[1])

	// Synthetic: a manifest pod without uid gets every event naming it.
	got = eventsAbout(idx, namespacedEventObject("Pod", "", "prod", "web", ""))
	assert.Len(t, got, 3)

	got = eventsAbout(idx, namespacedEventObject("Deployment", "apps", "prod", "web", "uid-d"))
	require.Len(t, got, 1)
	assert.Same(t, deploy, got[0])

	assert.Empty(t, eventsAbout(idx, namespacedEventObject("Pod", "", "prod", "gone", "")))
}

func TestEventsAboutNode(t *testing.T) {
	// Synthetic: the kubelet writes node events with the node name as uid and
	// no namespace (pkg/kubelet nodeRef); the node lifecycle controller has
	// written them into the default namespace.
	kubelet := testEvent(corev1.ObjectReference{Kind: "Node", Name: "n1", UID: "n1"})
	controller := testEvent(corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Namespace: "default", Name: "n1", UID: "uid-real"})
	other := testEvent(corev1.ObjectReference{Kind: "Node", Name: "n2", UID: "n2"})
	idx := indexEvents([]any{kubelet, controller, other})

	got := eventsAbout(idx, eventObject{kind: "Node", name: "n1", uid: "uid-real", clusterScoped: true})
	require.Len(t, got, 2)
	assert.Same(t, kubelet, got[0])
	assert.Same(t, controller, got[1])
}

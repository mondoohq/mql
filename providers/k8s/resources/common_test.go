// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"

	corev1 "k8s.io/api/core/v1"
)

// setStructuredErrors switches the ADR 046 structured-errors feature for one
// test, as the SDK does on Connect.
func setStructuredErrors(t *testing.T, on bool) {
	features := mql.Features{byte(mql.ResourceContext)}
	if on {
		features = append(features, byte(mql.StructuredErrors))
	}
	plugin.ReadFeatures([]byte(features))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

func TestIsListRefusal(t *testing.T) {
	assert.True(t, isListRefusal(refusedPodList()))
	assert.False(t, isListRefusal(nil))
	assert.False(t, isListRefusal(ErrResourceNotFound))
}

func TestResourceId(t *testing.T) {
	t.Run("namespaced resource", func(t *testing.T) {
		pod := corev1.Pod{
			Name:       "nginx",
			Namespace:  "test123",
			Kind:       "Pod",
			APIVersion: "v1",
		}

		id := objIdFromFields(pod.Kind, pod.Namespace, pod.Name)

		assert.NotEmpty(t, id)
		assert.Equal(t, "pod:test123:nginx", id)
	})

	t.Run("non-namespaced resource", func(t *testing.T) {
		ns := corev1.Namespace{
			Name:       "nginx",
			Kind:       "Namespace",
			APIVersion: "v1",
		}

		id := objIdFromFields(ns.Kind, ns.Namespace, ns.Name)

		assert.NotEmpty(t, id)
		assert.Equal(t, "namespace:nginx", id)
	})
}

func namedPod(namespace, name string) *mqlK8sPod {
	return &mqlK8sPod{
		Name:      plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		Namespace: plugin.TValue[string]{Data: namespace, State: plugin.StateIsSet},
	}
}

// Synthetic: two pods share a namespace and name, as two manifest files
// defining one object do.
func TestObjectIndex(t *testing.T) {
	first, dup, other := namedPod("prod", "web"), namedPod("prod", "web"), namedPod("staging", "web")
	list := &plugin.TValue[[]any]{Data: []any{first, dup, other, "not a resource"}, State: plugin.StateIsSet}
	keyOf := func(r plugin.Resource) (string, bool) {
		p := r.(*mqlK8sPod)
		return namespacedKey(p.Namespace.Data, p.Name.Data), true
	}
	k := &mqlK8s{}

	idx := k.objectIndex(list, keyOf)
	assert.Len(t, idx, 2)
	assert.Same(t, first, idx["prod/web"], "the first object with a key wins, as a scan of the list finds it")
	assert.Same(t, other, idx["staging/web"])

	calls := 0
	k.objectIndex(list, func(r plugin.Resource) (string, bool) { calls++; return keyOf(r) })
	assert.Zero(t, calls, "the index is built once per list")

	other2 := &plugin.TValue[[]any]{Data: []any{other}, State: plugin.StateIsSet}
	assert.Len(t, k.objectIndex(other2, keyOf), 1, "each list has its own index")
}

// A namespaced lookup by name matches the namespace too.
func TestInitNamespacedResourceLookup(t *testing.T) {
	runtime := exposureRuntime(t)

	pod, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("web-staging"),
		"namespace": llx.StringData("staging"),
	})
	require.NoError(t, err)
	assert.Equal(t, "staging", pod.(*mqlK8sPod).Namespace.Data)

	_, err = NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("web-1"),
		"namespace": llx.StringData("staging"),
	})
	assert.ErrorIs(t, err, ErrResourceNotFound)

	_, err = NewResource(runtime, "k8s.namespace", map[string]*llx.RawData{
		"name": llx.StringData("does-not-exist"),
	})
	assert.ErrorIs(t, err, ErrResourceNotFound)
}

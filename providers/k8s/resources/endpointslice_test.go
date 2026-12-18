// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Synthetic: only Pod targetRefs of the core group count, the namespace
// defaults to the slice's, and repeats collapse.
func TestEndpointPodRefs(t *testing.T) {
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a"},
		Endpoints: []discoveryv1.Endpoint{
			{TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "a"}},
			{TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "a", Namespace: "team-a"}},
			{TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "b", Namespace: "team-b", APIVersion: "v1"}},
			{TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "crd", APIVersion: "example.com/v1"}},
			{TargetRef: &corev1.ObjectReference{Kind: "Node", Name: "node-1"}},
			{TargetRef: &corev1.ObjectReference{Kind: "Pod"}},
			{},
		},
	}
	got := []string{}
	for _, ref := range endpointPodRefs(es) {
		got = append(got, ref.Namespace+"/"+ref.Name)
	}
	assert.Equal(t, []string{"team-a/a", "team-b/b"}, got)
	assert.Empty(t, endpointPodRefs(nil))
}

// Synthetic: a slice resolves its Pod targets; a recreated pod (other UID), a
// deleted pod and non-pod targets are not listed.
func TestEndpointSlicePods(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/endpointslice_pods.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	obj, err := NewResource(runtime, "k8s.endpointslice", map[string]*llx.RawData{
		"name":      llx.StringData("web-abcde"),
		"namespace": llx.StringData("team-a"),
	})
	require.NoError(t, err)
	pods := obj.(*mqlK8sEndpointslice).GetPods()
	require.NoError(t, pods.Error)
	got := []string{}
	for _, p := range pods.Data {
		got = append(got, p.(*mqlK8sPod).Name.Data)
	}
	assert.Equal(t, []string{"web-1", "web-2"}, got)
}

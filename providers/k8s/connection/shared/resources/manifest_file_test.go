// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// `kubectl get deploy,svc,ns -A -o yaml` writes one `kind: List` document.
// Its items are the objects; the List itself is not one.
// Synthetic: the shape kubectl writes for a mixed get; no cluster was dumped.
func TestResourcesFromManifestExpandsList(t *testing.T) {
	manifest := `apiVersion: v1
kind: List
metadata:
  resourceVersion: ""
items:
- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: web
    namespace: shop
  spec:
    template:
      spec:
        containers:
        - name: web
          image: nginx:1.27
          securityContext:
            privileged: true
- apiVersion: v1
  kind: Service
  metadata:
    name: web
    namespace: shop
  spec:
    type: LoadBalancer
- apiVersion: example.com/v1
  kind: Widget
  metadata:
    name: w1
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: after-the-list
`
	list, err := resources.ResourcesFromManifest(strings.NewReader(manifest))
	require.NoError(t, err)
	require.Len(t, list, 4)

	deployment, ok := list[0].(*appsv1.Deployment)
	require.True(t, ok, "list items decode to their typed object, got %T", list[0])
	assert.Equal(t, "shop", deployment.Namespace)
	require.NotNil(t, deployment.Spec.Template.Spec.Containers[0].SecurityContext.Privileged)
	assert.True(t, *deployment.Spec.Template.Spec.Containers[0].SecurityContext.Privileged)

	service, ok := list[1].(*corev1.Service)
	require.True(t, ok)
	assert.Equal(t, corev1.ServiceTypeLoadBalancer, service.Spec.Type)

	widget, ok := list[2].(*unstructured.Unstructured)
	require.True(t, ok, "unknown kinds in a list stay unstructured, got %T", list[2])
	assert.Equal(t, "Widget", widget.GetKind())

	assert.Equal(t, "after-the-list", list[3].(*corev1.ConfigMap).Name)
}

// A typed list may leave apiVersion and kind off its items; they come from
// the list. Nested lists are flattened and null items skipped.
// Synthetic: no target produced these shapes.
func TestResourcesFromManifestTypedAndNestedLists(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: DeploymentList
items:
- metadata:
    name: a
    namespace: ns
- metadata:
    name: b
    namespace: ns
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: List
  items:
  - apiVersion: v1
    kind: Namespace
    metadata:
      name: inner
- null
`
	list, err := resources.ResourcesFromManifest(strings.NewReader(manifest))
	require.NoError(t, err)
	require.Len(t, list, 3)
	for i, name := range []string{"a", "b"} {
		d, ok := list[i].(*appsv1.Deployment)
		require.True(t, ok, "got %T", list[i])
		assert.Equal(t, name, d.Name)
	}
	ns, ok := list[2].(*corev1.Namespace)
	require.True(t, ok, "got %T", list[2])
	assert.Equal(t, "inner", ns.Name)
}

func TestResourcesFromManifestEmptyList(t *testing.T) {
	list, err := resources.ResourcesFromManifest(strings.NewReader("apiVersion: v1\nkind: List\nitems: []\n"))
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestLoadManifestFile(t *testing.T) {
	f, err := os.Open("./testdata/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}

	list, err := resources.ResourcesFromManifest(f)
	require.NoError(t, err)
	assert.Equal(t, 1, len(list))

	resource := list[0]
	deployment := resource.(*appsv1.Deployment)
	assert.Equal(t, "mondoo", deployment.Name)
}

func TestLoadManifestDir(t *testing.T) {
	input, err := resources.MergeManifestFiles([]string{"./testdata/deployment.yaml", "./testdata/configmap.yaml", "./testdata/daemonset.yaml"})
	require.NoError(t, err)

	list, err := resources.ResourcesFromManifest(input)
	require.NoError(t, err)
	assert.Equal(t, 3, len(list))

	resource := list[0]
	deployment := resource.(*appsv1.Deployment)
	assert.Equal(t, "mondoo", deployment.Name)

	resource = list[1]
	configmap := resource.(*corev1.ConfigMap)
	assert.Equal(t, "mondoo-daemonset-config", configmap.Name)

	resource = list[2]
	daemonset := resource.(*appsv1.DaemonSet)
	assert.Equal(t, "mondoo", daemonset.Name)
}

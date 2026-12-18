// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func testObject(kind, namespace, name string) runtime.Object {
	u := &unstructured.Unstructured{Object: map[string]any{}}
	u.SetGroupVersionKind(schema.GroupVersionKind{Kind: kind, Version: "v1"})
	u.SetName(name)
	if namespace != "" {
		u.SetNamespace(namespace)
	}
	return u
}

func apiResource(kind string, namespaced bool) *ApiResource {
	return &ApiResource{
		Resource: metav1.APIResource{Kind: kind, Name: kind + "s", Namespaced: namespaced},
	}
}

func names(objs []runtime.Object) []string {
	out := make([]string, 0, len(objs))
	for _, o := range objs {
		out = append(out, o.(metav1.Object).GetName())
	}
	return out
}

// TestFilterResourceClusterScoped pins that a namespace filter never applies to
// cluster-scoped kinds. Those objects have an empty metadata.namespace, so
// comparing it to a requested namespace used to drop all of them and report the
// kind as empty — a scan scoped to a namespace saw zero Nodes, zero
// ClusterRoles and zero PersistentVolumes rather than the real ones.
func TestFilterResourceClusterScoped(t *testing.T) {
	objs := []runtime.Object{
		testObject("Node", "", "node-a"),
		testObject("Node", "", "node-b"),
	}

	res, err := FilterResource(apiResource("Node", false), objs, "", "prod")
	require.NoError(t, err)
	assert.Equal(t, []string{"node-a", "node-b"}, names(res),
		"cluster-scoped objects must survive a namespace filter")
}

// TestFilterResourceNamespaced pins that namespaced kinds still honor the
// namespace filter, so the cluster-scoped carve-out does not widen the scope of
// a namespaced scan.
func TestFilterResourceNamespaced(t *testing.T) {
	objs := []runtime.Object{
		testObject("Pod", "prod", "web"),
		testObject("Pod", "staging", "web"),
		testObject("Pod", "prod", "db"),
	}

	res, err := FilterResource(apiResource("Pod", true), objs, "", "prod")
	require.NoError(t, err)
	assert.Equal(t, []string{"web", "db"}, names(res))
}

func TestFilterResourceByName(t *testing.T) {
	tests := []struct {
		name       string
		kind       string
		namespaced bool
		objs       []runtime.Object
		wantName   string
		namespace  string
		expected   []string
	}{
		{
			name:       "name filter on a namespaced kind",
			kind:       "Pod",
			namespaced: true,
			objs: []runtime.Object{
				testObject("Pod", "prod", "web"),
				testObject("Pod", "prod", "db"),
			},
			wantName:  "web",
			namespace: "prod",
			expected:  []string{"web"},
		},
		{
			name:       "name filter on a cluster-scoped kind ignores the namespace",
			kind:       "ClusterRole",
			namespaced: false,
			objs: []runtime.Object{
				testObject("ClusterRole", "", "admin"),
				testObject("ClusterRole", "", "viewer"),
			},
			wantName:  "admin",
			namespace: "prod",
			expected:  []string{"admin"},
		},
		{
			name:       "other kinds are never returned",
			kind:       "Pod",
			namespaced: true,
			objs: []runtime.Object{
				testObject("Pod", "prod", "web"),
				testObject("Service", "prod", "web"),
			},
			namespace: "prod",
			expected:  []string{"web"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := FilterResource(apiResource(tt.kind, tt.namespaced), tt.objs, tt.wantName, tt.namespace)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, names(res))
		})
	}
}

// TestFilterResourceSkipsCustomResourceOfAnotherGroup pins that a custom
// resource whose kind shares a name with the requested type, but belongs to
// another API group, is not returned as that type.
func TestFilterResourceSkipsCustomResourceOfAnotherGroup(t *testing.T) {
	// Synthetic: Istio's Gateway and a Gateway API Gateway of the same name.
	groupObject := func(group, name string) runtime.Object {
		u := &unstructured.Unstructured{Object: map[string]any{}}
		u.SetGroupVersionKind(schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Gateway"})
		u.SetName(name)
		u.SetNamespace("prod")
		return u
	}
	objs := []runtime.Object{
		groupObject("gateway.networking.k8s.io", "public"),
		groupObject("networking.istio.io", "istio"),
	}

	tests := []struct {
		name     string
		group    string
		expected []string
	}{
		{"gateway api", "gateway.networking.k8s.io", []string{"public"}},
		{"istio", "networking.istio.io", []string{"istio"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resType := &ApiResource{
				Resource:     metav1.APIResource{Kind: "Gateway", Name: "gateways", Namespaced: true},
				GroupVersion: schema.GroupVersion{Group: tt.group, Version: "v1"},
			}
			res, err := FilterResource(resType, objs, "", "prod")
			require.NoError(t, err)
			assert.Equal(t, tt.expected, names(res))
		})
	}
}

// A manifest decodes the Gateway API Gateway as a typed object, so the group
// check must not depend on the object being unstructured. Built-in groups keep
// sharing typed objects of one kind.
func TestFilterResourceSkipsTypedObjectOfAnotherGroup(t *testing.T) {
	// Synthetic: Istio's Gateway beside a typed Gateway API Gateway, as
	// decoded from a manifest.
	objs, err := ResourcesFromManifest(strings.NewReader(`
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: public
  namespace: prod
spec:
  gatewayClassName: example
  listeners: []
---
apiVersion: networking.istio.io/v1
kind: Gateway
metadata:
  name: istio
  namespace: prod
`))
	require.NoError(t, err)
	require.Len(t, objs, 2)
	require.IsType(t, &gatewayv1.Gateway{}, objs[0])

	resType := func(group string) *ApiResource {
		return &ApiResource{
			Resource:     metav1.APIResource{Kind: "Gateway", Name: "gateways", Namespaced: true},
			GroupVersion: schema.GroupVersion{Group: group, Version: "v1"},
		}
	}
	res, err := FilterResource(resType("networking.istio.io"), objs, "", "prod")
	require.NoError(t, err)
	assert.Equal(t, []string{"istio"}, names(res))

	res, err = FilterResource(resType("gateway.networking.k8s.io"), objs, "", "prod")
	require.NoError(t, err)
	assert.Equal(t, []string{"public"}, names(res))

	// Synthetic: a typed Deployment of the retired extensions group is still
	// returned for the apps Deployment type.
	legacy := &appsv1.Deployment{}
	legacy.SetGroupVersionKind(schema.GroupVersionKind{Group: "extensions", Version: "v1beta1", Kind: "Deployment"})
	legacy.SetName("web")
	res, err = FilterResource(&ApiResource{
		Resource:     metav1.APIResource{Kind: "Deployment", Name: "deployments", Namespaced: true},
		GroupVersion: schema.GroupVersion{Group: "apps", Version: "v1"},
	}, []runtime.Object{legacy}, "", "")
	require.NoError(t, err)
	assert.Equal(t, []string{"web"}, names(res))
}

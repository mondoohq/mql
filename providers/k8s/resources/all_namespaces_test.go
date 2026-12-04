// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Synthetic: the root for cross-namespace relationships is a separate root
// only when the connection is scoped to some namespaces.
func TestK8sAllNamespacesRoot(t *testing.T) {
	unscoped := manifestRuntime(t, manifest.WithManifestFile("testdata/gateway_cross_namespace.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	root, err := k8sRoot(unscoped)
	require.NoError(t, err)
	all, err := k8sAllNamespacesRoot(unscoped)
	require.NoError(t, err)
	assert.Same(t, root, all)

	scoped := manifestRuntime(t, manifest.WithManifestFile("testdata/gateway_cross_namespace.yaml"), map[string]string{shared.OPTION_NAMESPACE: "infra"})
	root, err = k8sRoot(scoped)
	require.NoError(t, err)
	all, err = k8sAllNamespacesRoot(scoped)
	require.NoError(t, err)
	assert.NotSame(t, root, all)

	// The scoped root keeps its scope; the other root lists every namespace,
	// for the kinds a Gateway's relationships read.
	assert.Equal(t, []string{}, namespacedNames(t, root.GetHttpRoutes()))
	assert.Equal(t, []string{"team/team-route"}, namespacedNames(t, all.GetHttpRoutes()))
	assert.Equal(t, []string{"team/app", "other/api"}, namespacedNames(t, all.GetServices()))
}

// Synthetic: on an asset scoped to the Gateway's namespace, the Gateway's
// pods and routes include those of other namespaces, as on an unscoped asset.
func TestGatewayRelationshipsCrossNamespaceScope(t *testing.T) {
	for _, ns := range []string{"", "infra", "infra,team"} {
		t.Run("namespaces="+ns, func(t *testing.T) {
			runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/gateway_cross_namespace.yaml"), map[string]string{shared.OPTION_NAMESPACE: ns})
			obj, err := NewResource(runtime, "k8s.gateway", map[string]*llx.RawData{
				"name":      llx.StringData("web"),
				"namespace": llx.StringData("infra"),
			})
			require.NoError(t, err)
			gw := obj.(*mqlK8sGateway)

			pods := gw.GetPods()
			require.NoError(t, pods.Error)
			assert.ElementsMatch(t, []string{"x", "api-0"}, mqlResourceNames(t, pods.Data))
			assert.Equal(t, []string{"team/team-route"}, namespacedNames(t, gw.GetHttpRoutes()))
			assert.Equal(t, []string{"team/team-grpc"}, namespacedNames(t, gw.GetGrpcRoutes()))

			exps := gw.GetNetworkExposures()
			require.NoError(t, exps.Error)
			for _, e := range exps.Data {
				pods := e.(*mqlK8sNetworkExposure).GetPods()
				require.NoError(t, pods.Error)
				assert.ElementsMatch(t, []string{"x", "api-0"}, mqlResourceNames(t, pods.Data))
			}
		})
	}
}

type allNamespacesStub struct {
	shared.Connection
	scoped    []runtime.Object
	all       []runtime.Object
	allErr    error
	scopedErr error
}

func (c *allNamespacesStub) Resources(kind, name, namespace string) (*shared.ResourceResult, error) {
	return &shared.ResourceResult{Kind: kind, Resources: c.scoped}, c.scopedErr
}
func (c *allNamespacesStub) NamespaceScoped() bool { return true }
func (c *allNamespacesStub) AllNamespacesResources(kind string) (*shared.ResourceResult, error) {
	if c.allErr != nil {
		return nil, c.allErr
	}
	return &shared.ResourceResult{Kind: kind, Resources: c.all, AllNs: true}, nil
}

func scopePod(namespace, name string) runtime.Object {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
}

func objectKeys(t *testing.T, objs []runtime.Object) []string {
	t.Helper()
	out := []string{}
	for _, o := range objs {
		p := o.(*corev1.Pod)
		out = append(out, p.Namespace+"/"+p.Name)
	}
	return out
}

// Synthetic: a list across namespaces keeps the scoped objects when RBAC
// refuses it, whether the refusal is an error (structured errors) or an
// empty list (the connection's v13 behavior).
func TestAllNamespacesResources(t *testing.T) {
	scoped := []runtime.Object{scopePod("infra", "a")}

	c := &allNamespacesStub{scoped: scoped, all: []runtime.Object{scopePod("team", "b"), scopePod("infra", "a")}}
	res, err := allNamespacesResources(c, c, "pods")
	require.NoError(t, err)
	assert.Equal(t, []string{"team/b", "infra/a"}, objectKeys(t, res.Resources))

	c = &allNamespacesStub{scoped: scoped}
	res, err = allNamespacesResources(c, c, "pods")
	require.NoError(t, err)
	assert.Equal(t, []string{"infra/a"}, objectKeys(t, res.Resources))

	c = &allNamespacesStub{scoped: scoped, allErr: refusedPodList()}
	res, err = allNamespacesResources(c, c, "pods")
	require.NoError(t, err)
	assert.Equal(t, []string{"infra/a"}, objectKeys(t, res.Resources))

	c = &allNamespacesStub{scoped: scoped, allErr: errors.New("connection refused")}
	_, err = allNamespacesResources(c, c, "pods")
	assert.Error(t, err)
}

// Synthetic: objects of the second list already in the first, by namespace
// and name, are dropped; order is first list, then the rest of the second.
func TestMergeObjects(t *testing.T) {
	got := mergeObjects(
		[]runtime.Object{scopePod("a", "x"), scopePod("b", "x")},
		[]runtime.Object{scopePod("b", "x"), scopePod("a", "y"), scopePod("a", "y")},
	)
	assert.Equal(t, []string{"a/x", "b/x", "a/y"}, objectKeys(t, got))
	assert.Empty(t, mergeObjects(nil, nil))
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// newFakeDynamicClient builds a fake dynamic client with the pods list kind
// registered so List() can resolve the list GVK before the reactors fire.
func newFakeDynamicClient() *dynamicfake.FakeDynamicClient {
	gvr := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvr: "PodList"},
	)
}

func podsApiResource() ApiResource {
	return ApiResource{
		Resource:     metav1.APIResource{Name: "pods", Namespaced: false, Kind: "Pod"},
		GroupVersion: schema.GroupVersion{Group: "", Version: "v1"},
	}
}

func unstructuredPod(name string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": name, "namespace": "default"},
	}}
}

// TestGetKindResources_ForbiddenIsSwallowed verifies the v13 behavior, kept
// while structured errors are off: a permission error is swallowed and the
// kind reads as empty.
func TestGetKindResources_ForbiddenIsSwallowed(t *testing.T) {
	setStructuredErrors(t, false)
	client := newFakeDynamicClient()
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, k8sErrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("forbidden"))
	})

	d := &Discovery{dynClient: client}
	out, err := d.GetKindResources(context.Background(), podsApiResource(), "", true)
	require.NoError(t, err, "a forbidden error must be swallowed, not propagated")
	assert.Empty(t, out)
}

func setStructuredErrors(t *testing.T, on bool) {
	features := mql.Features{byte(mql.ResourceContext)}
	if on {
		features = append(features, byte(mql.StructuredErrors))
	}
	plugin.ReadFeatures([]byte(features))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

func deploymentsApiResource() ApiResource {
	return ApiResource{
		Resource:     metav1.APIResource{Name: "deployments", Namespaced: true, Kind: "Deployment"},
		GroupVersion: schema.GroupVersion{Group: "apps", Version: "v1"},
	}
}

// With structured errors a refused list is a Forbidden error naming the RBAC
// permission, not an empty list that reads as "this cluster has no pods".
func TestGetKindResources_ForbiddenIsClassified(t *testing.T) {
	setStructuredErrors(t, true)
	client := newFakeDynamicClient()
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, k8sErrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("forbidden"))
	})

	d := &Discovery{dynClient: client}
	out, err := d.GetKindResources(context.Background(), podsApiResource(), "", true)
	require.Error(t, err)
	assert.Nil(t, out)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, []string{"list pods"}, lerr.Permissions)
	assert.True(t, k8sErrors.IsForbidden(err), "the API server's error stays reachable")
}

// A refusal partway through a paged list returns the refusal, not the pages
// read before it: a truncated list would read as the complete one.
func TestGetKindResources_ForbiddenMidPaginationIsNotPartial(t *testing.T) {
	setStructuredErrors(t, true)
	client := newFakeDynamicClient()
	call := 0
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		call++
		if call == 1 {
			list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{unstructuredPod("pod-1")}}
			list.SetContinue("page-2-token")
			return true, list, nil
		}
		return true, nil, k8sErrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("forbidden"))
	})

	d := &Discovery{dynClient: client}
	out, err := d.GetKindResources(context.Background(), podsApiResource(), "", true)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.Nil(t, out)
}

// A 401 means the credential is rejected for every later call too, so it is
// Unauthenticated and scoped to the whole asset.
func TestGetKindResources_UnauthorizedIsAssetScoped(t *testing.T) {
	setStructuredErrors(t, true)
	client := newFakeDynamicClient()
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, k8sErrors.NewUnauthorized("token expired")
	})

	d := &Discovery{dynClient: client}
	_, err := d.GetKindResources(context.Background(), podsApiResource(), "", true)
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, lerr.Scope)
}

func TestListPermission(t *testing.T) {
	assert.Equal(t, "list pods", listPermission(podsApiResource()))
	assert.Equal(t, "list deployments.apps", listPermission(deploymentsApiResource()))
}

// TestGetKindResources_OtherErrorPropagates verifies that a non-permission
// error (throttling, transient API-server failure, expired continue token) is
// propagated instead of being silently turned into an empty result that looks
// like "this kind has no objects".
func TestGetKindResources_OtherErrorPropagates(t *testing.T) {
	client := newFakeDynamicClient()
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("the server was unable to handle the request")
	})

	d := &Discovery{dynClient: client}
	_, err := d.GetKindResources(context.Background(), podsApiResource(), "", true)
	require.Error(t, err, "a non-permission error must propagate")
}

// TestGetKindResources_Pagination verifies that all pages are concatenated by
// following the continue token rather than truncating at the first page.
func TestGetKindResources_Pagination(t *testing.T) {
	client := newFakeDynamicClient()

	call := 0
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		call++
		list := &unstructured.UnstructuredList{}
		switch call {
		case 1:
			list.Items = []unstructured.Unstructured{unstructuredPod("pod-1")}
			list.SetContinue("page-2-token")
		default:
			list.Items = []unstructured.Unstructured{unstructuredPod("pod-2")}
			list.SetContinue("")
		}
		return true, list, nil
	})

	d := &Discovery{dynClient: client}
	out, err := d.GetKindResources(context.Background(), podsApiResource(), "", true)
	require.NoError(t, err)
	assert.Equal(t, 2, call, "both pages must be requested")
	require.Len(t, out, 2, "results from every page must be concatenated")
}

// A refused list that reads as empty is still told apart from an empty one.
func TestListRefusal(t *testing.T) {
	setStructuredErrors(t, false)
	refuse := true
	client := newFakeDynamicClient()
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		if refuse {
			return true, nil, k8sErrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("forbidden"))
		}
		return true, &unstructured.UnstructuredList{}, nil
	})
	d := &Discovery{dynClient: client}
	require.NoError(t, d.ListRefusal(podsApiResource()))

	_, err := d.GetKindResources(context.Background(), podsApiResource(), "", true)
	require.NoError(t, err)
	assert.ErrorIs(t, d.ListRefusal(podsApiResource()), llx.ErrForbidden)

	refuse = false
	_, err = d.GetKindResources(context.Background(), podsApiResource(), "", true)
	require.NoError(t, err)
	assert.NoError(t, d.ListRefusal(podsApiResource()), "a later list that succeeds clears the refusal")
}

// Connections name an in-cluster scan after the first node. The nodes are read
// once for all of them, and only the first one.
func TestFirstNodeName(t *testing.T) {
	client := kubefake.NewClientset()
	fail := true
	var limits []int64
	client.PrependReactor("list", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		limits = append(limits, a.(k8stesting.ListActionImpl).ListOptions.Limit)
		if fail {
			return true, nil, errors.New("etcdserver: request timed out")
		}
		return true, &corev1.NodeList{Items: []corev1.Node{{Name: "node-a"}}}, nil
	})
	d := &Discovery{Clientset: client}

	_, err := d.FirstNodeName(context.Background())
	require.Error(t, err)

	fail = false
	for range 3 {
		name, err := d.FirstNodeName(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "node-a", name)
	}
	assert.Equal(t, []int64{1, 1}, limits, "a failure is retried, a name is kept")
}

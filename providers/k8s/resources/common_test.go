// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"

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

func TestResolveAssetObject(t *testing.T) {
	// Synthetic: asset labels as discovery writes them; no target needed.
	t.Run("asset of the resource's kind", func(t *testing.T) {
		obj := assetObject{kind: "Pod", namespace: "x", name: "a", platform: "k8s-pod"}
		assert.NoError(t, resolveAssetObject("k8s.pod", "a name", obj))
	})

	t.Run("kind is compared without case", func(t *testing.T) {
		obj := assetObject{kind: "ClusterRoleBinding", name: "admin"}
		assert.NoError(t, resolveAssetObject("k8s.rbac.clusterrolebinding", "a name", obj))
	})

	t.Run("object asset with neither kind label nor platform keeps the name lookup", func(t *testing.T) {
		assert.NoError(t, resolveAssetObject("k8s.pod", "a name", assetObject{name: "a"}))
	})

	t.Run("namespace asset has no kind label, the platform names the kind", func(t *testing.T) {
		// Measured: the namespace asset of --discover auto on a manifest has a
		// name label and platform k8s-namespace, but no kind label.
		obj := assetObject{name: "x", platform: "k8s-namespace"}
		assert.NoError(t, resolveAssetObject("k8s.namespace", "an id or a name", obj))

		err := resolveAssetObject("k8s.pod", "an id, or a name and namespace", obj)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Equal(t, "k8s.pod needs an id, or a name and namespace, or a pod asset (this asset is a k8s-namespace)", err.Error())
	})

	t.Run("asset of another kind", func(t *testing.T) {
		obj := assetObject{kind: "Deployment", namespace: "x", name: "d", platform: "k8s-deployment"}
		err := resolveAssetObject("k8s.pod", "an id, or a name and namespace", obj)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Equal(t, "k8s.pod needs an id, or a name and namespace, or a pod asset (this asset is a k8s-deployment)", err.Error())
	})

	t.Run("asset of another kind without a platform", func(t *testing.T) {
		err := resolveAssetObject("k8s.namespace", "an id or a name", assetObject{kind: "Pod", name: "a"})
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Equal(t, "k8s.namespace needs an id or a name, or a namespace asset (this asset is a k8s-pod)", err.Error())
	})

	t.Run("cluster or manifest asset", func(t *testing.T) {
		err := resolveAssetObject("k8s.pod", "a name", assetObject{platform: "k8s-manifest"})
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Equal(t, "k8s.pod needs a name, or a pod asset (this asset is a k8s-manifest)", err.Error())
	})

	t.Run("asset with nothing to go on", func(t *testing.T) {
		err := resolveAssetObject("k8s.pod", "a name", assetObject{})
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Equal(t, "k8s.pod needs a name, or a pod asset (this asset is not a Kubernetes object)", err.Error())
	})
}

// Synthetic: a Pod and a Deployment in one namespace, plus a Pod that shares
// the Deployment's name, as in a manifest scanned with --discover auto.
const assetObjectManifest = `apiVersion: v1
kind: Namespace
metadata: {name: x}
---
apiVersion: v1
kind: Pod
metadata: {name: a, namespace: x}
spec: {containers: [{name: c, image: nginx}]}
---
apiVersion: v1
kind: Pod
metadata: {name: d, namespace: x}
spec: {containers: [{name: c, image: nginx}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: d, namespace: x}
spec:
  selector: {matchLabels: {app: d}}
  template:
    metadata: {labels: {app: d}}
    spec: {containers: [{name: c, image: nginx}]}
`

// assetObjectRuntime connects to assetObjectManifest with the labels and
// platform discovery gives the asset of one object. Empty values are left out,
// as on the manifest asset.
func assetObjectRuntime(t *testing.T, kind, namespace, name, platform string) *plugin.Runtime {
	t.Helper()
	asset := &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
		Labels:      map[string]string{},
		Platform:    &inventory.Platform{Name: platform},
	}
	if kind != "" {
		asset.Labels["k8s.mondoo.com/kind"] = kind
	}
	if name != "" {
		asset.Labels["k8s.mondoo.com/name"] = name
	}
	if namespace != "" {
		asset.Labels["k8s.mondoo.com/namespace"] = namespace
	}
	conn, err := manifest.NewConnection(0, asset, manifest.WithManifestContent([]byte(assetObjectManifest)))
	require.NoError(t, err)
	return &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
}

func TestInitNamespacedResource_AssetObject(t *testing.T) {
	t.Run("asset's own object", func(t *testing.T) {
		runtime := assetObjectRuntime(t, "Pod", "x", "a", "k8s-pod")
		res, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, "a", res.(*mqlK8sPod).GetName().Data)
	})

	t.Run("asset of another kind is not applicable", func(t *testing.T) {
		// Before the kind check this resolved the Pod named like the
		// Deployment, a different object.
		runtime := assetObjectRuntime(t, "Deployment", "x", "d", "k8s-deployment")
		_, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Contains(t, err.Error(), "k8s.pod needs an id, or a name and namespace, or a pod asset (this asset is a k8s-deployment)")

		res, err := NewResource(runtime, "k8s.deployment", map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, "d", res.(*mqlK8sDeployment).GetName().Data)
	})

	t.Run("namespace asset is not applicable", func(t *testing.T) {
		// Before, this looked for a Pod named like the namespace.
		runtime := assetObjectRuntime(t, "", "", "x", "k8s-namespace")
		_, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{})
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Contains(t, err.Error(), "this asset is a k8s-namespace")
	})

	t.Run("manifest asset is not applicable", func(t *testing.T) {
		runtime := assetObjectRuntime(t, "", "", "", "k8s-manifest")
		_, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Contains(t, err.Error(), "this asset is a k8s-manifest")
	})

	t.Run("name and namespace win over the asset", func(t *testing.T) {
		runtime := assetObjectRuntime(t, "Deployment", "x", "d", "k8s-deployment")
		res, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
			"name":      llx.StringData("a"),
			"namespace": llx.StringData("x"),
		})
		require.NoError(t, err)
		assert.Equal(t, "a", res.(*mqlK8sPod).GetName().Data)
	})

	t.Run("id wins over the asset", func(t *testing.T) {
		// Before, the asset's name replaced the id and this resolved pod d.
		runtime := assetObjectRuntime(t, "Deployment", "x", "d", "k8s-deployment")
		res, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
			"id": llx.StringData("pod:x:a"),
		})
		require.NoError(t, err)
		assert.Equal(t, "a", res.(*mqlK8sPod).GetName().Data)
	})

	t.Run("missing object names what was looked up", func(t *testing.T) {
		runtime := assetObjectRuntime(t, "Pod", "x", "gone", "k8s-pod")
		_, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{})
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrResourceNotFound))
		assert.Contains(t, err.Error(), `k8s.pod in namespace "x" with name "gone" not found`)

		_, err = NewResource(runtime, "k8s.pod", map[string]*llx.RawData{"id": llx.StringData("pod:x:gone")})
		assert.True(t, errors.Is(err, ErrResourceNotFound))
		assert.Contains(t, err.Error(), `k8s.pod with id "pod:x:gone" not found`)
	})
}

func TestInitResource_AssetObject(t *testing.T) {
	t.Run("asset's own object", func(t *testing.T) {
		// Namespace assets have no kind label, only the platform.
		runtime := assetObjectRuntime(t, "", "", "x", "k8s-namespace")
		res, err := NewResource(runtime, "k8s.namespace", map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, "x", res.(*mqlK8sNamespace).GetName().Data)
	})

	t.Run("asset of another kind is not applicable", func(t *testing.T) {
		runtime := assetObjectRuntime(t, "Pod", "x", "a", "k8s-pod")
		_, err := NewResource(runtime, "k8s.namespace", map[string]*llx.RawData{})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		assert.Contains(t, err.Error(), "k8s.namespace needs an id or a name, or a namespace asset (this asset is a k8s-pod)")
	})

	t.Run("missing object names what was looked up", func(t *testing.T) {
		runtime := assetObjectRuntime(t, "Pod", "x", "a", "k8s-pod")
		_, err := NewResource(runtime, "k8s.namespace", map[string]*llx.RawData{"name": llx.StringData("gone")})
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrResourceNotFound))
		assert.Contains(t, err.Error(), `k8s.namespace with name "gone" not found`)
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

// Two files of one manifest folder may declare the same object, once per
// environment. Each keeps its own settings, containers and source.
func TestSameNameObjectsInSeveralFiles(t *testing.T) {
	const deployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: %d
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
        - name: web
          image: registry.example.com/web:%s
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  type: ClusterIP
  externalIPs: ["%s"]
`
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "dev.yaml"), fmt.Appendf(nil, deployment, 1, "dev", "10.0.0.1"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "prod.yaml"), fmt.Appendf(nil, deployment, 3, "prod", "8.8.4.4"), 0o600))
	runtime := manifestRuntime(t, manifest.WithManifestFile(dir))
	root, err := k8sRoot(runtime)
	require.NoError(t, err)

	deployments := root.GetDeployments()
	require.NoError(t, deployments.Error)
	require.Len(t, deployments.Data, 2)
	for i, want := range []struct {
		env      string
		replicas int64
		exposed  bool
	}{{"dev", 1, false}, {"prod", 3, true}} {
		d := deployments.Data[i].(*mqlK8sDeployment)
		assert.Equal(t, "deployment:default:web@"+want.env+".yaml", d.Id.Data)
		assert.Equal(t, want.replicas, d.GetDesiredReplicas().Data)
		containers := d.GetContainers()
		require.NoError(t, containers.Error)
		require.Len(t, containers.Data, 1)
		assert.Equal(t, "registry.example.com/web:"+want.env, containers.Data[0].(*mqlK8sContainer).ImageName.Data)
		assert.Equal(t, filepath.Join(dir, want.env+".yaml"), d.GetContext().Data.Path.Data)

		exposures := root.GetServices().Data[i].(*mqlK8sService).GetNetworkExposures()
		require.NoError(t, exposures.Error)
		require.Len(t, exposures.Data, 1)
		assert.Equal(t, want.exposed, exposures.Data[0].(*mqlK8sNetworkExposure).InternetExposed.Data)
	}
}

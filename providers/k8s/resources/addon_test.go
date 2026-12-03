// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	corev1 "k8s.io/api/core/v1"
)

func workloadNames(list []any) []string {
	out := []string{}
	for _, r := range list {
		switch w := r.(type) {
		case *mqlK8sDeployment:
			out = append(out, w.Name.Data)
		case *mqlK8sDaemonset:
			out = append(out, w.Name.Data)
		case *mqlK8sStatefulset:
			out = append(out, w.Name.Data)
		}
	}
	return out
}

// Synthetic: testdata/addons.yaml, add-on workloads read from a manifest,
// with no pods.
func TestK8sAddons(t *testing.T) {
	runtime := newManifestRuntime(t, "./testdata/addons.yaml")
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	require.NoError(t, err)

	res := o.(*mqlK8s).GetAddons()
	require.NoError(t, res.Error)

	got := map[string]*mqlK8sAddon{}
	for _, r := range res.Data {
		a := r.(*mqlK8sAddon)
		got[a.Namespace.Data+"/"+a.Name.Data] = a
	}
	// The web namespace runs plain nginx with an istio sidecar and an
	// ingress-nginx label: none of it is an add-on.
	assert.ElementsMatch(t, []string{
		"argocd/argocd",
		"flux-system/flux",
		"ingress-nginx/ingress-nginx",
		"istio-system/istio",
		"kube-system/cilium",
		"kube-system/coredns",
		"team-b/ingress-nginx",
	}, keysOf(got))

	cilium := got["kube-system/cilium"]
	assert.Equal(t, "cni", cilium.Category.Data)
	// The agent's tag wins over the operator's, which is listed first.
	assert.Equal(t, "1.18.0", cilium.Version.Data)
	assert.Equal(t, []string{"cilium-operator"}, workloadNames(cilium.Deployments.Data))
	assert.Equal(t, []string{"cilium"}, workloadNames(cilium.Daemonsets.Data))
	assert.Empty(t, cilium.Statefulsets.Data)

	assert.Equal(t, "1.11.3", got["kube-system/coredns"].Version.Data)
	assert.Equal(t, "dns", got["kube-system/coredns"].Category.Data)

	// Mirrored image with tag and digest.
	nginx := got["ingress-nginx/ingress-nginx"]
	assert.Equal(t, "ingress", nginx.Category.Data)
	assert.Equal(t, "1.15.1", nginx.Version.Data)
	assert.Equal(t, "1.14.0", got["team-b/ingress-nginx"].Version.Data)
	assert.NotEqual(t, nginx.__id, got["team-b/ingress-nginx"].__id)

	assert.Equal(t, "1.27.0", got["istio-system/istio"].Version.Data)

	// Flux controllers carry no release version.
	flux := got["flux-system/flux"]
	assert.True(t, flux.Version.IsNull())
	assert.ElementsMatch(t, []string{"kustomize-controller", "source-controller"}, workloadNames(flux.Deployments.Data))

	// latest and digest-only images give no version; the add-on groups the
	// Deployment and the StatefulSet.
	argo := got["argocd/argocd"]
	assert.True(t, argo.Version.IsNull())
	assert.Equal(t, []string{"argocd-server"}, workloadNames(argo.Deployments.Data))
	assert.Equal(t, []string{"argocd-application-controller"}, workloadNames(argo.Statefulsets.Data))
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestAddonGroupsAddWorkload(t *testing.T) {
	// Synthetic: an add-on image in an init container alone does not make an add-on.
	t.Run("init container ignored", func(t *testing.T) {
		g := addonGroups{}
		g.addWorkload("ns", &corev1.PodSpec{
			InitContainers: []corev1.Container{{Image: "quay.io/cilium/cilium:v1.18.0"}},
			Containers:     []corev1.Container{{Image: "busybox:1.36"}},
		}, func(*addonGroup) { t.Fatal("added") })
		assert.Empty(t, g)
	})

	// Synthetic: two containers of one product list the workload once.
	t.Run("workload listed once per add-on", func(t *testing.T) {
		g := addonGroups{}
		n := 0
		g.addWorkload("ns", &corev1.PodSpec{Containers: []corev1.Container{
			{Image: "quay.io/jetstack/cert-manager-controller:v1.15.0"},
			{Image: "quay.io/jetstack/cert-manager-webhook:v1.15.0"},
		}}, func(*addonGroup) { n++ })
		assert.Equal(t, 1, n)
		require.Contains(t, g, "ns/cert-manager")
		assert.Equal(t, "1.15.0", g["ns/cert-manager"].version)
	})

	// Synthetic: a non-primary component sets no version.
	t.Run("non-primary component", func(t *testing.T) {
		g := addonGroups{}
		g.addWorkload("ns", &corev1.PodSpec{Containers: []corev1.Container{
			{Image: "quay.io/cilium/hubble-relay:v1.18.0"},
		}}, func(*addonGroup) {})
		require.Contains(t, g, "ns/cilium")
		assert.Equal(t, "", g["ns/cilium"].version)
	})

	// Synthetic: the same product in two namespaces is two add-ons.
	t.Run("namespaces separate", func(t *testing.T) {
		g := addonGroups{}
		spec := &corev1.PodSpec{Containers: []corev1.Container{{Image: "ghcr.io/kyverno/kyverno:v1.12.0"}}}
		g.addWorkload("a", spec, func(*addonGroup) {})
		g.addWorkload("b", spec, func(*addonGroup) {})
		assert.Len(t, g, 2)
	})
}

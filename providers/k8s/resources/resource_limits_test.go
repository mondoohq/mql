// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// TestResourceLimitRollups_Fixtures checks the rollups against the shared
// workload fixtures: the hardened deployment sets full CPU/memory
// limits+requests, while the risky one sets none.
func TestResourceLimitRollups_Fixtures(t *testing.T) {
	k8s := workloadSecurityK8s(t)

	t.Run("fully constrained workload", func(t *testing.T) {
		d := deploymentByName(t, k8s, "hardened")
		assert.True(t, d.GetHasCpuLimit().Data, "hasCpuLimit")
		assert.True(t, d.GetHasMemoryLimit().Data, "hasMemoryLimit")
		assert.True(t, d.GetHasResourceLimits().Data, "hasResourceLimits")
		assert.True(t, d.GetHasCpuRequest().Data, "hasCpuRequest")
		assert.True(t, d.GetHasMemoryRequest().Data, "hasMemoryRequest")
		assert.True(t, d.GetHasResourceRequests().Data, "hasResourceRequests")
	})

	t.Run("unconstrained workload", func(t *testing.T) {
		d := deploymentByName(t, k8s, "risky")
		assert.False(t, d.GetHasCpuLimit().Data, "hasCpuLimit")
		assert.False(t, d.GetHasMemoryLimit().Data, "hasMemoryLimit")
		assert.False(t, d.GetHasResourceLimits().Data, "hasResourceLimits")
		assert.False(t, d.GetHasCpuRequest().Data, "hasCpuRequest")
		assert.False(t, d.GetHasMemoryRequest().Data, "hasMemoryRequest")
		assert.False(t, d.GetHasResourceRequests().Data, "hasResourceRequests")
	})
}

// TestResourceRequestRollups_Fixtures reads the per-resource request predicates
// through the resources, from testdata/resource-requests.yaml (synthetic).
func TestResourceRequestRollups_Fixtures(t *testing.T) {
	k8s := k8sFromManifestFile(t, "./testdata/resource-requests.yaml")

	type want struct{ cpu, mem, both bool }
	deployments := k8s.GetDeployments()
	require.NoError(t, deployments.Error)
	got := map[string]want{}
	for _, x := range deployments.Data {
		d := x.(*mqlK8sDeployment)
		require.NoError(t, d.GetHasCpuRequest().Error)
		require.NoError(t, d.GetHasMemoryRequest().Error)
		got[d.GetName().Data] = want{d.GetHasCpuRequest().Data, d.GetHasMemoryRequest().Data, d.GetHasResourceRequests().Data}
	}
	assert.Equal(t, map[string]want{
		"cpu-request-only":            {cpu: true},
		"memory-limit-only":           {mem: true},
		"zero-cpu-request":            {mem: true},
		"pod-level-requests":          {cpu: true, mem: true, both: true},
		"init-without-memory-request": {cpu: true},
	}, got)

	cronjobs := k8s.GetCronjobs()
	require.NoError(t, cronjobs.Error)
	require.Len(t, cronjobs.Data, 1)
	c := cronjobs.Data[0].(*mqlK8sCronjob)
	assert.True(t, c.GetHasCpuRequest().Data, "cronjob jobTemplate requests cpu")
	assert.False(t, c.GetHasMemoryRequest().Data, "cronjob jobTemplate has no memory request")
	assert.False(t, c.GetHasResourceRequests().Data)

	pods := k8s.GetPods()
	require.NoError(t, pods.Error)
	require.Len(t, pods.Data, 1)
	p := pods.Data[0].(*mqlK8sPod)
	assert.False(t, p.GetHasCpuRequest().Data)
	assert.True(t, p.GetHasMemoryRequest().Data)
}

func qty(s string) resource.Quantity { return resource.MustParse(s) }

// TestResourceLimitRollups_Helpers exercises the spec helpers directly, covering
// partial coverage, init containers, and the nil/empty cases.
func TestResourceLimitRollups_Helpers(t *testing.T) {
	bothLimits := corev1.ResourceList{corev1.ResourceCPU: qty("500m"), corev1.ResourceMemory: qty("256Mi")}
	bothRequests := corev1.ResourceList{corev1.ResourceCPU: qty("100m"), corev1.ResourceMemory: qty("128Mi")}

	t.Run("nil spec is false", func(t *testing.T) {
		assert.False(t, specHasCPULimit(nil))
		assert.False(t, specHasMemoryLimit(nil))
		assert.False(t, specHasResourceLimits(nil))
		assert.False(t, specHasCPURequest(nil))
		assert.False(t, specHasMemoryRequest(nil))
		assert.False(t, specHasResourceRequests(nil))
	})

	// Synthetic: a CPU request alone covers CPU but not memory.
	t.Run("cpu request only", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{
			{Name: "a", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: qty("100m")}}},
		}}
		assert.True(t, specHasCPURequest(spec))
		assert.False(t, specHasMemoryRequest(spec))
		assert.False(t, specHasResourceRequests(spec))
	})

	// Synthetic: an init container without a memory request fails memory only.
	t.Run("init container without memory request", func(t *testing.T) {
		spec := &corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "init", Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceCPU: qty("50m")},
			}}},
			Containers: []corev1.Container{{Name: "a", Resources: corev1.ResourceRequirements{Requests: bothRequests}}},
		}
		assert.True(t, specHasCPURequest(spec))
		assert.False(t, specHasMemoryRequest(spec))
	})

	t.Run("all set", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{
			{Name: "a", Resources: corev1.ResourceRequirements{Limits: bothLimits, Requests: bothRequests}},
		}}
		assert.True(t, specHasResourceLimits(spec))
		assert.True(t, specHasResourceRequests(spec))
	})

	t.Run("memory limit missing on one container", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{
			{Name: "a", Resources: corev1.ResourceRequirements{Limits: bothLimits}},
			{Name: "b", Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: qty("250m")}}},
		}}
		assert.True(t, specHasCPULimit(spec), "both set cpu")
		assert.False(t, specHasMemoryLimit(spec), "container b lacks memory limit")
		assert.False(t, specHasResourceLimits(spec))
	})

	t.Run("init container without limits fails", func(t *testing.T) {
		spec := &corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "init"}},
			Containers:     []corev1.Container{{Name: "a", Resources: corev1.ResourceRequirements{Limits: bothLimits}}},
		}
		assert.False(t, specHasResourceLimits(spec), "init container is unbounded")
	})

	t.Run("ephemeral containers are ignored", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Containers: []corev1.Container{{Name: "a", Resources: corev1.ResourceRequirements{Limits: bothLimits, Requests: bothRequests}}},
			EphemeralContainers: []corev1.EphemeralContainer{
				{Name: "debug"},
			},
		}
		assert.True(t, specHasResourceLimits(spec), "ephemeral debug container must not flip the result")
	})

	t.Run("zero quantity does not count as set", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{
			{Name: "a", Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{
				corev1.ResourceCPU: qty("0"), corev1.ResourceMemory: qty("0"),
			}}},
		}}
		assert.False(t, specHasCPULimit(spec))
		assert.False(t, specHasMemoryLimit(spec))
	})

	// Measured: Deployment pod template on minikube, Kubernetes v1.37.0,
	// 2026-12-03. The template kept limits {cpu: 100m, memory: 32Mi} and no
	// requests; the pod it created had requests {cpu: 100m, memory: 32Mi}
	// (kubectl get pod -o jsonpath), defaulted from the limits.
	t.Run("limits without requests count as requests", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{
			{Name: "c", Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{
				corev1.ResourceCPU: qty("100m"), corev1.ResourceMemory: qty("32Mi"),
			}}},
		}}
		assert.True(t, specHasCPURequest(spec))
		assert.True(t, specHasMemoryRequest(spec))
		assert.True(t, specHasResourceRequests(spec))
	})

	// Measured: Deployment pod template on minikube, Kubernetes v1.37.0,
	// 2026-12-03, with spec.resources.limits {cpu: 200m, memory: 64Mi} and two
	// containers without resources. The pod it created had pod-level requests
	// {cpu: 200m, memory: 64Mi}.
	t.Run("pod-level limits on a measured template", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Resources: &corev1.ResourceRequirements{Limits: corev1.ResourceList{
				corev1.ResourceCPU: qty("200m"), corev1.ResourceMemory: qty("64Mi"),
			}},
			Containers: []corev1.Container{{Name: "c"}, {Name: "d"}},
		}
		assert.True(t, specHasResourceLimits(spec))
		assert.True(t, specHasResourceRequests(spec))
	})

	// Synthetic: a request present for one resource, limit only for the other.
	t.Run("request for cpu and limit only for memory", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{
			{Name: "a", Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceCPU: qty("100m")},
				Limits:   corev1.ResourceList{corev1.ResourceMemory: qty("256Mi")},
			}},
		}}
		assert.True(t, specHasResourceRequests(spec))
		assert.False(t, specHasResourceLimits(spec), "no cpu limit")
	})

	// Synthetic: an explicit zero request is not replaced by the limit.
	t.Run("explicit zero request is not defaulted", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{
			{Name: "a", Resources: corev1.ResourceRequirements{
				Limits:   bothLimits,
				Requests: corev1.ResourceList{corev1.ResourceCPU: qty("0")},
			}},
		}}
		assert.False(t, specHasCPURequest(spec), "explicit zero cpu request")
		assert.True(t, specHasMemoryRequest(spec), "memory limit stands in")
		assert.False(t, specHasResourceRequests(spec))
	})

	// Synthetic: pod-level resources (PodLevelResources, Kubernetes 1.32+)
	// with containers that set none of their own.
	t.Run("pod-level limits cover every container", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Resources:      &corev1.ResourceRequirements{Limits: bothLimits},
			InitContainers: []corev1.Container{{Name: "init"}},
			Containers:     []corev1.Container{{Name: "a"}, {Name: "b"}},
		}
		assert.True(t, specHasCPULimit(spec))
		assert.True(t, specHasMemoryLimit(spec))
		assert.True(t, specHasResourceLimits(spec))
		assert.True(t, specHasResourceRequests(spec), "pod-level limits default the pod-level requests")
	})

	t.Run("pod-level requests cover requests, not limits", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Resources:  &corev1.ResourceRequirements{Requests: bothRequests},
			Containers: []corev1.Container{{Name: "a"}},
		}
		assert.True(t, specHasCPURequest(spec))
		assert.True(t, specHasMemoryRequest(spec))
		assert.True(t, specHasResourceRequests(spec))
		assert.False(t, specHasResourceLimits(spec))
	})

	t.Run("pod-level cpu limit with container memory limits", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Resources: &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: qty("1")}},
			Containers: []corev1.Container{
				{Name: "a", Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: qty("128Mi")}}},
				{Name: "b"},
			},
		}
		assert.True(t, specHasCPULimit(spec))
		assert.False(t, specHasMemoryLimit(spec), "container b has no memory limit and the pod sets none")
	})

	t.Run("empty pod-level resources change nothing", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Resources:  &corev1.ResourceRequirements{},
			Containers: []corev1.Container{{Name: "a"}},
		}
		assert.False(t, specHasResourceLimits(spec))
		assert.False(t, specHasResourceRequests(spec))
	})
}

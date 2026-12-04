// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

// This file wires container resource-constraint rollup predicates onto every
// workload kind. Unbounded containers are a denial-of-service / noisy-neighbor
// risk, so these complement the security rollups in workload_security.go with
// an availability view:
//
//   hasCpuLimit / hasMemoryLimit  every container sets that limit
//   hasResourceLimits             every container sets both CPU and memory limits
//   hasCpuRequest / hasMemoryRequest  every container sets that request
//   hasResourceRequests           every container sets both CPU and memory requests
//
// A request counts as set when the container sets the matching limit: the API
// server defaults a missing request to the limit when it admits the pod, so a
// manifest or pod template that sets only limits runs with requests.
//
// Pod-level resources (spec.resources, Kubernetes 1.32+) bound the pod as a
// whole: a pod-level limit covers every container for that resource, and a
// pod-level request (or a pod-level limit, defaulted the same way) covers the
// request.
//
// Only regular and init containers are considered. Ephemeral containers are
// excluded because they are transient debug aids, not part of the steady-state
// workload (and the Kubernetes API disallows setting resources on them anyway),
// so counting them would make every workload with a debug container report false.

import (
	corev1 "k8s.io/api/core/v1"
)

func resourceContainers(spec *corev1.PodSpec) []corev1.Container {
	if spec == nil {
		return nil
	}
	out := make([]corev1.Container, 0, len(spec.Containers)+len(spec.InitContainers))
	out = append(out, spec.Containers...)
	out = append(out, spec.InitContainers...)
	return out
}

// resourceQuantitySet reports whether the resource list sets a non-zero quantity
// for the named resource.
func resourceQuantitySet(list corev1.ResourceList, name corev1.ResourceName) bool {
	q, ok := list[name]
	return ok && !q.IsZero()
}

// specAllContainersHave reports whether every resource-bearing container has the
// named quantity in its limits (when limits is true) or requests list, taking
// pod-level resources and request-from-limit defaulting into account.
func specAllContainersHave(spec *corev1.PodSpec, limits bool, name corev1.ResourceName) bool {
	containers := resourceContainers(spec)
	// A pod with no regular or init containers is treated as unconstrained.
	if len(containers) == 0 {
		return false
	}
	// Pod-level resources bound all containers together.
	if spec.Resources != nil {
		podList := spec.Resources.Limits
		if !limits {
			podList = effectiveRequests(*spec.Resources)
		}
		if resourceQuantitySet(podList, name) {
			return true
		}
	}
	for _, c := range containers {
		if limits {
			if !resourceQuantitySet(c.Resources.Limits, name) {
				return false
			}
			continue
		}
		if !resourceQuantitySet(effectiveRequests(c.Resources), name) {
			return false
		}
	}
	return true
}

// effectiveRequests returns the container's requests as the API server admits
// them: a resource with a limit but no request entry gets the limit as its
// request. An explicit request, zero included, is kept as written.
func effectiveRequests(r corev1.ResourceRequirements) corev1.ResourceList {
	out := make(corev1.ResourceList, len(r.Requests)+len(r.Limits))
	for name, q := range r.Limits {
		out[name] = q
	}
	for name, q := range r.Requests {
		out[name] = q
	}
	return out
}

func specHasCPULimit(spec *corev1.PodSpec) bool {
	return specAllContainersHave(spec, true, corev1.ResourceCPU)
}

func specHasMemoryLimit(spec *corev1.PodSpec) bool {
	return specAllContainersHave(spec, true, corev1.ResourceMemory)
}

func specHasResourceLimits(spec *corev1.PodSpec) bool {
	return specHasCPULimit(spec) && specHasMemoryLimit(spec)
}

func specHasCPURequest(spec *corev1.PodSpec) bool {
	return specAllContainersHave(spec, false, corev1.ResourceCPU)
}

func specHasMemoryRequest(spec *corev1.PodSpec) bool {
	return specAllContainersHave(spec, false, corev1.ResourceMemory)
}

func specHasResourceRequests(spec *corev1.PodSpec) bool {
	return specHasCPURequest(spec) && specHasMemoryRequest(spec)
}

// ---- per-kind wiring ----

func (k *mqlK8sPod) hasCpuLimit() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sPod) hasMemoryLimit() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sPod) hasCpuRequest() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sPod) hasMemoryRequest() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sPod) hasResourceLimits() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sPod) hasResourceRequests() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

func (k *mqlK8sDeployment) hasCpuLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sDeployment) hasMemoryLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sDeployment) hasCpuRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sDeployment) hasMemoryRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sDeployment) hasResourceLimits() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sDeployment) hasResourceRequests() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

func (k *mqlK8sDaemonset) hasCpuLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sDaemonset) hasMemoryLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sDaemonset) hasCpuRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sDaemonset) hasMemoryRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sDaemonset) hasResourceLimits() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sDaemonset) hasResourceRequests() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

func (k *mqlK8sStatefulset) hasCpuLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sStatefulset) hasMemoryLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sStatefulset) hasCpuRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sStatefulset) hasMemoryRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sStatefulset) hasResourceLimits() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sStatefulset) hasResourceRequests() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

func (k *mqlK8sReplicaset) hasCpuLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sReplicaset) hasMemoryLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sReplicaset) hasCpuRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sReplicaset) hasMemoryRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sReplicaset) hasResourceLimits() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sReplicaset) hasResourceRequests() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

func (k *mqlK8sJob) hasCpuLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sJob) hasMemoryLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sJob) hasCpuRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sJob) hasMemoryRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sJob) hasResourceLimits() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sJob) hasResourceRequests() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

func (k *mqlK8sCronjob) hasCpuLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sCronjob) hasMemoryLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sCronjob) hasCpuRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sCronjob) hasMemoryRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sCronjob) hasResourceLimits() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sCronjob) hasResourceRequests() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

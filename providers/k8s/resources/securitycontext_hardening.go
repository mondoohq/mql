// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	corev1 "k8s.io/api/core/v1"
)

// These predicates report a single hardening dimension of a workload as a
// fact, without computing the full podSecurityStandard level. They reuse the
// Pod Security Standards helpers in pod_security_standards.go only where those
// carry no policy relaxation.

// specUsesUnconfinedAppArmor reports whether any container (or the pod) sets a
// typed AppArmor profile other than RuntimeDefault or Localhost.
func specUsesUnconfinedAppArmor(spec *corev1.PodSpec) bool {
	return !specBaselineAppArmor(spec)
}

// usesUnconfinedAppArmorOf also reads the per-container AppArmor annotations of
// the pod or pod template: the kubelet honors them, and the API server copies
// them into the typed fields only when it creates a pod, so templates and
// manifests carry them as written.
func usesUnconfinedAppArmorOf(annotations map[string]string, spec *corev1.PodSpec, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	return !appArmorAnnotationsAllowed(annotations) || specUsesUnconfinedAppArmor(spec), nil
}

// specUsesUnmaskedProcMount reports whether any container sets procMount to a
// value other than Default (i.e. Unmasked), which exposes masked /proc paths.
// Unlike the baseline check, it does not exempt pods with hostUsers: false.
func specUsesUnmaskedProcMount(spec *corev1.PodSpec) bool {
	return !specDefaultProcMount(spec)
}

// specHasUnsafeSysctls reports whether the pod requests any sysctl outside the
// kubelet's safe set.
func specHasUnsafeSysctls(spec *corev1.PodSpec) bool {
	return !specBaselineSysctls(spec)
}

func (k *mqlK8sPod) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sPod) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sPod) hasUnsafeSysctls() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

func (k *mqlK8sDeployment) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sDeployment) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sDeployment) hasUnsafeSysctls() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

func (k *mqlK8sDaemonset) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sDaemonset) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sDaemonset) hasUnsafeSysctls() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

func (k *mqlK8sStatefulset) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sStatefulset) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sStatefulset) hasUnsafeSysctls() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

func (k *mqlK8sReplicaset) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sReplicaset) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sReplicaset) hasUnsafeSysctls() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

func (k *mqlK8sJob) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sJob) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sJob) hasUnsafeSysctls() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

func (k *mqlK8sCronjob) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sCronjob) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sCronjob) hasUnsafeSysctls() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

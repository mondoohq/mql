// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

// This file wires Secret-consumption rollups onto every workload kind, the
// "what secrets can a compromised pod reach?" view that complements the
// security rollups. k8s.secret.usedBy() already answers the reverse (which pods
// reference a Secret); these answer it from the workload side:
//
//   usesSecretsAsEnv()    a Secret is injected as an environment variable
//   mountsSecretVolumes() a Secret is mounted as a volume
//   secrets()             every Secret the workload references
//   configMaps()          every ConfigMap the workload references
//   consumedSecrets()     names of those Secrets (deprecated)
//
// Environment-variable injection is called out separately because it is the
// higher-risk path: env values leak into process listings, crash dumps, and
// child processes, where a mounted file does not.

import (
	"slices"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
)

func specUsesSecretsAsEnv(spec *corev1.PodSpec) bool {
	for _, c := range allWorkloadContainers(spec) {
		for _, e := range c.Env {
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				return true
			}
		}
		for _, ef := range c.EnvFrom {
			if ef.SecretRef != nil {
				return true
			}
		}
	}
	return false
}

func specMountsSecretVolumes(spec *corev1.PodSpec) bool {
	if spec == nil {
		return false
	}
	for i := range spec.Volumes {
		v := spec.Volumes[i]
		if v.Secret != nil {
			return true
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.Secret != nil {
					return true
				}
			}
		}
	}
	return false
}

// podSpecRefs holds the names of the Secrets and ConfigMaps a pod spec
// references, deduplicated, in order of first appearance. Every reference
// resolves in the pod's own namespace.
type podSpecRefs struct {
	secrets    []string
	configMaps []string
}

// podSpecReferences collects every Secret and ConfigMap reference of a pod
// spec. It is the single definition of a reference: the secrets and configMaps
// lists, consumedSecrets, and the usedBy and isUnused checks all read it, so
// they cannot disagree about what a pod consumes.
func podSpecReferences(spec *corev1.PodSpec) podSpecRefs {
	var refs podSpecRefs
	if spec == nil {
		return refs
	}
	addSecret := func(name string) { refs.secrets = appendUniqueName(refs.secrets, name) }
	addConfigMap := func(name string) { refs.configMaps = appendUniqueName(refs.configMaps, name) }

	for _, c := range allWorkloadContainers(spec) {
		for _, e := range c.Env {
			if e.ValueFrom == nil {
				continue
			}
			if e.ValueFrom.SecretKeyRef != nil {
				addSecret(e.ValueFrom.SecretKeyRef.Name)
			}
			if e.ValueFrom.ConfigMapKeyRef != nil {
				addConfigMap(e.ValueFrom.ConfigMapKeyRef.Name)
			}
		}
		for _, ef := range c.EnvFrom {
			if ef.SecretRef != nil {
				addSecret(ef.SecretRef.Name)
			}
			if ef.ConfigMapRef != nil {
				addConfigMap(ef.ConfigMapRef.Name)
			}
		}
	}
	for i := range spec.Volumes {
		vs := spec.Volumes[i].VolumeSource
		for _, name := range volumeSourceSecretNames(vs) {
			addSecret(name)
		}
		for _, name := range volumeConfigMapNames(vs) {
			addConfigMap(name)
		}
	}
	for _, ips := range spec.ImagePullSecrets {
		addSecret(ips.Name)
	}
	return refs
}

func appendUniqueName(names []string, name string) []string {
	if name == "" || slices.Contains(names, name) {
		return names
	}
	return append(names, name)
}

// volumeSourceSecretNames lists every Secret a pod volume reads: a secret
// source, the secret sources of a projected volume, a CSI volume's
// nodePublishSecretRef, and the credentials of in-tree volume plugins.
func volumeSourceSecretNames(vs corev1.VolumeSource) []string {
	out := volumeSecretNames(vs)
	localRef := func(ref *corev1.LocalObjectReference) {
		if ref != nil && ref.Name != "" {
			out = append(out, ref.Name)
		}
	}
	if vs.CSI != nil {
		localRef(vs.CSI.NodePublishSecretRef)
	}
	if vs.AzureFile != nil && vs.AzureFile.SecretName != "" {
		out = append(out, vs.AzureFile.SecretName)
	}
	if vs.CephFS != nil {
		localRef(vs.CephFS.SecretRef)
	}
	if vs.Cinder != nil {
		localRef(vs.Cinder.SecretRef)
	}
	if vs.FlexVolume != nil {
		localRef(vs.FlexVolume.SecretRef)
	}
	if vs.ISCSI != nil {
		localRef(vs.ISCSI.SecretRef)
	}
	if vs.RBD != nil {
		localRef(vs.RBD.SecretRef)
	}
	if vs.ScaleIO != nil {
		localRef(vs.ScaleIO.SecretRef)
	}
	if vs.StorageOS != nil {
		localRef(vs.StorageOS.SecretRef)
	}
	return out
}

// specConsumedSecrets returns the deduplicated names of every Secret the
// workload references.
func specConsumedSecrets(spec *corev1.PodSpec) []any {
	names := podSpecReferences(spec).secrets
	out := make([]any, 0, len(names))
	for _, name := range names {
		out = append(out, name)
	}
	return out
}

// specSecrets resolves the Secrets a pod spec references to the Secrets of
// its namespace. A reference to a Secret that does not exist is skipped.
func specSecrets(runtime *plugin.Runtime, namespace string, spec *corev1.PodSpec, err error) ([]any, error) {
	if err != nil {
		return nil, err
	}
	return resolveNamespaced[*mqlK8sSecret](runtime, namespace, podSpecReferences(spec).secrets,
		func(x *mqlK8s) *plugin.TValue[[]any] { return x.GetSecrets() })
}

// specConfigMaps resolves the ConfigMaps a pod spec references to the
// ConfigMaps of its namespace. A reference to a ConfigMap that does not exist
// is skipped.
func specConfigMaps(runtime *plugin.Runtime, namespace string, spec *corev1.PodSpec, err error) ([]any, error) {
	if err != nil {
		return nil, err
	}
	return resolveNamespaced[*mqlK8sConfigmap](runtime, namespace, podSpecReferences(spec).configMaps,
		func(x *mqlK8s) *plugin.TValue[[]any] { return x.GetConfigmaps() })
}

// ---- per-kind wiring ----

func (k *mqlK8sPod) usesSecretsAsEnv() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sPod) mountsSecretVolumes() (bool, error) {
	spec, err := k.podSpecTyped()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sPod) consumedSecrets() ([]any, error) {
	spec, err := k.podSpecTyped()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sPod) secrets() ([]any, error) {
	spec, err := k.podSpecTyped()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sPod) configMaps() ([]any, error) {
	spec, err := k.podSpecTyped()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sDeployment) usesSecretsAsEnv() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sDeployment) mountsSecretVolumes() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sDeployment) consumedSecrets() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sDeployment) secrets() ([]any, error) {
	spec, err := k.securitySpec()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sDeployment) configMaps() ([]any, error) {
	spec, err := k.securitySpec()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sDaemonset) usesSecretsAsEnv() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sDaemonset) mountsSecretVolumes() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sDaemonset) consumedSecrets() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sDaemonset) secrets() ([]any, error) {
	spec, err := k.securitySpec()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sDaemonset) configMaps() ([]any, error) {
	spec, err := k.securitySpec()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sStatefulset) usesSecretsAsEnv() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sStatefulset) mountsSecretVolumes() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sStatefulset) consumedSecrets() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sStatefulset) secrets() ([]any, error) {
	spec, err := k.securitySpec()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sStatefulset) configMaps() ([]any, error) {
	spec, err := k.securitySpec()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sReplicaset) usesSecretsAsEnv() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sReplicaset) mountsSecretVolumes() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sReplicaset) consumedSecrets() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sReplicaset) secrets() ([]any, error) {
	spec, err := k.securitySpec()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sReplicaset) configMaps() ([]any, error) {
	spec, err := k.securitySpec()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sJob) usesSecretsAsEnv() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sJob) mountsSecretVolumes() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sJob) consumedSecrets() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sJob) secrets() ([]any, error) {
	spec, err := k.securitySpec()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sJob) configMaps() ([]any, error) {
	spec, err := k.securitySpec()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sCronjob) usesSecretsAsEnv() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sCronjob) mountsSecretVolumes() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sCronjob) consumedSecrets() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sCronjob) secrets() ([]any, error) {
	spec, err := k.securitySpec()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sCronjob) configMaps() ([]any, error) {
	spec, err := k.securitySpec()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

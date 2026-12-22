// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sReplicationcontrollerInternal struct {
	obj *corev1.ReplicationController
}

func (k *mqlK8s) replicationcontrollers() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(corev1.SchemeGroupVersion.WithKind("replicationcontrollers")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		rc, ok := resource.(*corev1.ReplicationController)
		if !ok {
			return nil, errors.New("not a k8s replicationcontroller")
		}
		ts := obj.GetCreationTimestamp()
		r, err := CreateResource(k.MqlRuntime, "k8s.replicationcontroller", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"namespace":       llx.StringData(obj.GetNamespace()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sReplicationcontroller).obj = rc
		return r, nil
	})
}

func initK8sReplicationcontroller(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sReplicationcontroller](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetReplicationcontrollers() })
}

func (k *mqlK8sNamespace) replicationcontrollers() ([]any, error) {
	return filterByNamespace[*mqlK8sReplicationcontroller](k.MqlRuntime, k.Name.Data, func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetReplicationcontrollers() })
}

func (k *mqlK8sPod) replicationController() (*mqlK8sReplicationcontroller, error) {
	owner, err := k.controller("replicationcontrollers by name", func(r *mqlK8s) *plugin.TValue[[]any] { return r.GetReplicationcontrollers() },
		replicationControllerObject, replicationControllerOwner)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		k.ReplicationController.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return owner.(*mqlK8sReplicationcontroller), nil
}

func (k *mqlK8sReplicationcontroller) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sReplicationcontroller) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sReplicationcontroller) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sReplicationcontroller) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sReplicationcontroller) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sReplicationcontroller) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func (k *mqlK8sReplicationcontroller) podSpec() (map[string]any, error) {
	spec, err := k.securitySpec()
	if err != nil || spec == nil {
		return nil, err
	}
	return convert.JsonToDict(spec)
}

func (k *mqlK8sReplicationcontroller) initContainers() ([]any, error) {
	if k.obj.Spec.Template == nil {
		return []any{}, nil
	}
	return getContainers(k.obj, &k.obj.ObjectMeta, k.MqlRuntime, InitContainerType)
}

func (k *mqlK8sReplicationcontroller) containers() ([]any, error) {
	if k.obj.Spec.Template == nil {
		return []any{}, nil
	}
	return getContainers(k.obj, &k.obj.ObjectMeta, k.MqlRuntime, ContainerContainerType)
}

// rcSelector returns the labels a ReplicationController selects pods by. The
// API server defaults an empty selector to the pod template's labels, which a
// manifest has not been through, so the same default is applied here. It
// returns nil when there is nothing to select by: an empty selector would
// otherwise match every pod in the namespace.
func rcSelector(rc *corev1.ReplicationController) map[string]string {
	if len(rc.Spec.Selector) > 0 {
		return rc.Spec.Selector
	}
	if rc.Spec.Template != nil && len(rc.Spec.Template.Labels) > 0 {
		return rc.Spec.Template.Labels
	}
	return nil
}

func (k *mqlK8sReplicationcontroller) selector() (map[string]any, error) {
	return convert.MapToInterfaceMap(rcSelector(k.obj)), nil
}

func (k *mqlK8sReplicationcontroller) pods() ([]any, error) {
	sel := rcSelector(k.obj)
	if sel == nil {
		return []any{}, nil
	}
	return workloadPods(k.MqlRuntime, &metav1.LabelSelector{MatchLabels: sel}, k.obj.Namespace, directOwners(k.obj.UID))
}

// exposures returns the network exposures that route to this
// ReplicationController's pods or, through a Service, to its pod template.
func (k *mqlK8sReplicationcontroller) exposures() ([]any, error) {
	return exposuresForWorkload(k.MqlRuntime, k.GetPods(), k.GetServices())
}

func (k *mqlK8sReplicationcontroller) desiredReplicas() (int64, error) {
	if k.obj.Spec.Replicas == nil {
		return 1, nil
	}
	return int64(*k.obj.Spec.Replicas), nil
}

func (k *mqlK8sReplicationcontroller) minReadySeconds() (int64, error) {
	return int64(k.obj.Spec.MinReadySeconds), nil
}

func (k *mqlK8sReplicationcontroller) replicas() (int64, error) {
	return int64(k.obj.Status.Replicas), nil
}

func (k *mqlK8sReplicationcontroller) fullyLabeledReplicas() (int64, error) {
	return int64(k.obj.Status.FullyLabeledReplicas), nil
}

func (k *mqlK8sReplicationcontroller) readyReplicas() (int64, error) {
	return int64(k.obj.Status.ReadyReplicas), nil
}

func (k *mqlK8sReplicationcontroller) availableReplicas() (int64, error) {
	return int64(k.obj.Status.AvailableReplicas), nil
}

func (k *mqlK8sReplicationcontroller) observedGeneration() (int64, error) {
	return k.obj.Status.ObservedGeneration, nil
}

func (k *mqlK8sReplicationcontroller) conditions() ([]any, error) {
	return convert.JsonToDictSlice(k.obj.Status.Conditions)
}

// The pod-template checks below are the same ones every other workload kind
// exposes, computed by the shared spec helpers.

// securitySpec returns the pod template's spec, or nil when the controller
// has no template.
func (k *mqlK8sReplicationcontroller) securitySpec() (*corev1.PodSpec, error) {
	if k.obj.Spec.Template == nil {
		return nil, nil
	}
	return resources.GetPodSpec(k.obj)
}

func (k *mqlK8sReplicationcontroller) serviceAccountName() (string, error) {
	spec, err := k.securitySpec()
	if err != nil || spec == nil {
		return "", err
	}
	return spec.ServiceAccountName, nil
}

func (k *mqlK8sReplicationcontroller) serviceAccount() (*mqlK8sServiceaccount, error) {
	spec, err := k.securitySpec()
	return serviceAccountFromSpec(k.MqlRuntime, k.Namespace.Data, spec, err, &k.ServiceAccount)
}

func (k *mqlK8sReplicationcontroller) automountServiceAccountToken() (bool, error) {
	spec, err := k.securitySpec()
	if err != nil {
		return false, err
	}
	return effectiveAutomountServiceAccountToken(k.MqlRuntime, spec, k.Namespace.Data), nil
}

func (k *mqlK8sReplicationcontroller) hostNetwork() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, func(s *corev1.PodSpec) bool { return s != nil && s.HostNetwork })
}

func (k *mqlK8sReplicationcontroller) hostPID() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, func(s *corev1.PodSpec) bool { return s != nil && s.HostPID })
}

func (k *mqlK8sReplicationcontroller) hostIPC() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, func(s *corev1.PodSpec) bool { return s != nil && s.HostIPC })
}

func (k *mqlK8sReplicationcontroller) hostAliases() ([]any, error) {
	return hostAliasesFromSpec(k.securitySpec())
}

func (k *mqlK8sReplicationcontroller) securityContext() (map[string]any, error) {
	return dictFromSpec(k.securitySpec())
}

func (k *mqlK8sReplicationcontroller) runsPrivileged() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specRunsPrivileged)
}

func (k *mqlK8sReplicationcontroller) allowsPrivilegeEscalation() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specAllowsPrivilegeEscalation)
}

func (k *mqlK8sReplicationcontroller) runsAsRoot() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specRunsAsRoot)
}

func (k *mqlK8sReplicationcontroller) hasWritableRootFilesystem() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasWritableRootFilesystem)
}

func (k *mqlK8sReplicationcontroller) dropsAllCapabilities() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specDropsAllCapabilities)
}

func (k *mqlK8sReplicationcontroller) addedCapabilities() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specAddedCapabilities)
}

func (k *mqlK8sReplicationcontroller) usesHostNamespaces() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesHostNamespaces)
}

func (k *mqlK8sReplicationcontroller) usesHostPath() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesHostPath)
}

func (k *mqlK8sReplicationcontroller) hostUsers() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHostUsers)
}

func (k *mqlK8sReplicationcontroller) volumes() ([]any, error) {
	spec, err := k.securitySpec()
	return volumesFromSpec(k.MqlRuntime, k.Id.Data, k.Namespace.Data, spec, err)
}

func (k *mqlK8sReplicationcontroller) usesUnconfinedSeccomp() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnconfinedSeccomp)
}

func (k *mqlK8sReplicationcontroller) hasSeccompProfile() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasSeccompProfile)
}

func (k *mqlK8sReplicationcontroller) usesUnconfinedAppArmor() (bool, error) {
	return usesUnconfinedAppArmorOf(k.podSecurityTemplate())
}

func (k *mqlK8sReplicationcontroller) usesUnmaskedProcMount() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesUnmaskedProcMount)
}

func (k *mqlK8sReplicationcontroller) hasUnsafeSysctls() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasUnsafeSysctls)
}

func (k *mqlK8sReplicationcontroller) hasCpuLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPULimit)
}

func (k *mqlK8sReplicationcontroller) hasMemoryLimit() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryLimit)
}

func (k *mqlK8sReplicationcontroller) hasCpuRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasCPURequest)
}

func (k *mqlK8sReplicationcontroller) hasMemoryRequest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasMemoryRequest)
}

func (k *mqlK8sReplicationcontroller) hasResourceLimits() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceLimits)
}

func (k *mqlK8sReplicationcontroller) hasResourceRequests() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specHasResourceRequests)
}

// podSecurityTemplate returns the pod template's annotations and spec; both
// are nil when the controller has no template.
func (k *mqlK8sReplicationcontroller) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	if k.obj.Spec.Template == nil {
		return nil, nil, nil
	}
	spec, err := resources.GetPodSpec(k.obj)
	return k.obj.Spec.Template.Annotations, spec, err
}

func (k *mqlK8sReplicationcontroller) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sReplicationcontroller) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sReplicationcontroller) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}

func (k *mqlK8sReplicationcontroller) usesSecretsAsEnv() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesSecretsAsEnv)
}

func (k *mqlK8sReplicationcontroller) mountsSecretVolumes() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specMountsSecretVolumes)
}

func (k *mqlK8sReplicationcontroller) consumedSecrets() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specConsumedSecrets)
}

func (k *mqlK8sReplicationcontroller) secrets() ([]any, error) {
	spec, err := k.securitySpec()
	return specSecrets(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sReplicationcontroller) configMaps() ([]any, error) {
	spec, err := k.securitySpec()
	return specConfigMaps(k.MqlRuntime, k.Namespace.Data, spec, err)
}

func (k *mqlK8sReplicationcontroller) usesImageDigest() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesImageDigest)
}

func (k *mqlK8sReplicationcontroller) usesLatestTag() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesLatestTag)
}

func (k *mqlK8sReplicationcontroller) imageRegistries() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specImageRegistries)
}

func (k *mqlK8sReplicationcontroller) usesAlwaysImagePullPolicy() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specUsesAlwaysImagePullPolicy)
}

func (k *mqlK8sReplicationcontroller) risksStaleImage() (bool, error) {
	spec, err := k.securitySpec()
	return boolFromSpec(spec, err, specRisksStaleImage)
}

func (k *mqlK8sReplicationcontroller) containerImages() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specContainerImages)
}

func (k *mqlK8sReplicationcontroller) unpinnedImages() ([]any, error) {
	spec, err := k.securitySpec()
	return stringsFromSpec(spec, err, specUnpinnedImages)
}

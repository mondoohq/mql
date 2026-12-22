// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"slices"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	"go.mondoo.com/mql/types"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sPodInternal struct {
	lock sync.Mutex
	obj  runtime.Object
}

func (k *mqlK8sPod) getPod() (*corev1.Pod, error) {
	p, ok := k.obj.(*corev1.Pod)
	if ok {
		return p, nil
	}
	return nil, errors.New("invalid k8s pod")
}

func (k *mqlK8s) pods() ([]any, error) {
	return k.resourcesToMql(gvkString(corev1.SchemeGroupVersion.WithKind("pods")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		r, err := CreateResource(k.MqlRuntime, "k8s.pod", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"namespace":       llx.StringData(obj.GetNamespace()),
			"apiVersion":      llx.StringData(objT.GetAPIVersion()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
		})
		if err != nil {
			return nil, err
		}

		r.(*mqlK8sPod).obj = resource
		return r, nil
	})
}

func (k *mqlK8sPod) manifest() (map[string]any, error) {
	manifest, err := convert.JsonToDict(k.obj)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

func (k *mqlK8sPod) podSpec() (map[string]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	podSpec, err := resources.GetPodSpec(pod)
	if err != nil {
		return nil, err
	}
	dict, err := convert.JsonToDict(podSpec)
	if err != nil {
		return nil, err
	}
	return dict, nil
}

func (k *mqlK8sPod) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sPod(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sPod](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetPods() })
}

func (k *mqlK8sPod) initContainers() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return getContainers(pod, &pod.ObjectMeta, k.MqlRuntime, InitContainerType)
}

func (k *mqlK8sPod) ephemeralContainers() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return getContainers(pod, &pod.ObjectMeta, k.MqlRuntime, EphemeralContainerType)
}

func (k *mqlK8sPod) containers() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return getContainers(pod, &pod.ObjectMeta, k.MqlRuntime, ContainerContainerType)
}

func (k *mqlK8sPod) containerStatuses() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}

	resp := []any{}
	// A pod's runtime state lives in three separate status slices. Reading only
	// the first one hid every sidecar (init containers with restartPolicy
	// Always, GA since 1.29) and every attached ephemeral debug container, so
	// "no container has restarted" passed without ever looking at them.
	statusGroups := []struct {
		kind     string
		statuses []corev1.ContainerStatus
	}{
		{"containerstatus", pod.Status.ContainerStatuses},
		{"initcontainerstatus", pod.Status.InitContainerStatuses},
		{"ephemeralcontainerstatus", pod.Status.EphemeralContainerStatuses},
	}
	for _, group := range statusGroups {
		for _, c := range group.statuses {
			state, err := convert.JsonToDict(c.State)
			if err != nil {
				return nil, err
			}
			lastState, err := convert.JsonToDict(c.LastTerminationState)
			if err != nil {
				return nil, err
			}
			statusResources, err := convert.JsonToDict(c.Resources)
			if err != nil {
				return nil, err
			}

			args := map[string]*llx.RawData{
				// The status kind is part of the key: a sidecar and a regular
				// container may share a name across the two slices.
				"__id":         llx.StringData(string(pod.GetUID()) + "-" + group.kind + "-" + c.Name),
				"name":         llx.StringData(c.Name),
				"ready":        llx.BoolData(c.Ready),
				"started":      llx.BoolDataPtr(c.Started),
				"restartCount": llx.IntData(int64(c.RestartCount)),
				"image":        llx.StringData(c.Image),
				"imageId":      llx.StringData(c.ImageID),
				"containerId":  llx.StringData(c.ContainerID),
				"state":        llx.DictData(state),
				"lastState":    llx.DictData(lastState),
				"resources":    llx.DictData(statusResources),
			}
			for k, v := range containerStatusUserArgs(c.User) {
				args[k] = v
			}
			mqlContainer, err := CreateResource(k.MqlRuntime, ResourceK8sContainerStatus, args)
			if err != nil {
				return nil, err
			}
			resp = append(resp, mqlContainer)
		}
	}
	return resp, nil
}

func (k *mqlK8sPod) annotations() (map[string]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return convert.MapToInterfaceMap(pod.GetAnnotations()), nil
}

func (k *mqlK8sPod) labels() (map[string]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return convert.MapToInterfaceMap(pod.GetLabels()), nil
}

func (k *mqlK8sPod) node() (*mqlK8sNode, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	podSpec, err := resources.GetPodSpec(pod)
	if err != nil {
		return nil, err
	}

	// Unscheduled pods have no node assigned yet.
	if podSpec.NodeName == "" {
		k.Node.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	node, err := NewResource(k.MqlRuntime, "k8s.node", map[string]*llx.RawData{
		"name": llx.StringData(podSpec.NodeName),
	})
	if err != nil {
		// Nodes are cluster-scoped, so they aren't loaded when queried
		// from a namespace-scoped asset, and a scheduled node can also be
		// drained or removed. Resolve to null; surface other errors.
		if errors.Is(err, ErrResourceNotFound) {
			k.Node.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}

	return node.(*mqlK8sNode), nil
}

func (k *mqlK8sPod) podSpecTyped() (*corev1.PodSpec, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return &pod.Spec, nil
}

func (k *mqlK8sPod) nodeName() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return spec.NodeName, nil
}

func (k *mqlK8sPod) nodeSelector() (map[string]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.MapToInterfaceMap(spec.NodeSelector), nil
}

func (k *mqlK8sPod) tolerations() ([]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(spec.Tolerations)
}

func (k *mqlK8sPod) topologySpreadConstraints() ([]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(spec.TopologySpreadConstraints)
}

func (k *mqlK8sPod) affinity() (map[string]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDict(spec.Affinity)
}

func (k *mqlK8sPod) priorityClassName() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return spec.PriorityClassName, nil
}

func (k *mqlK8sPod) priorityClass() (*mqlK8sPriorityclass, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	if spec.PriorityClassName == "" {
		k.PriorityClass.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	pc, err := NewResource(k.MqlRuntime, "k8s.priorityclass", map[string]*llx.RawData{
		"name": llx.StringData(spec.PriorityClassName),
	})
	if err != nil {
		// PriorityClass is cluster-scoped, so it isn't loaded when queried
		// from a namespace-scoped asset, and a referenced PriorityClass
		// may have been deleted. Resolve to null; surface other errors.
		if errors.Is(err, ErrResourceNotFound) {
			k.PriorityClass.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return pc.(*mqlK8sPriorityclass), nil
}

func (k *mqlK8sPod) preemptionPolicy() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	if spec.PreemptionPolicy == nil {
		k.PreemptionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(*spec.PreemptionPolicy), nil
}

func (k *mqlK8sPod) schedulerName() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return spec.SchedulerName, nil
}

func (k *mqlK8sPod) runtimeClassName() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	if spec.RuntimeClassName == nil {
		return "", nil
	}
	return *spec.RuntimeClassName, nil
}

// runtimeClass resolves the pod's runtimeClassName to the RuntimeClass
// object. It scans the already-fetched class list rather than calling
// NewResource per pod, which would run the target's init before the runtime
// cache is consulted and turn one list call into one per pod.
func (k *mqlK8sPod) runtimeClass() (*mqlK8sRuntimeclass, error) {
	name := k.GetRuntimeClassName()
	if name.Error != nil {
		return nil, name.Error
	}
	if name.Data == "" {
		k.RuntimeClass.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	classes := o.(*mqlK8s).GetRuntimeClasses()
	if classes.Error != nil {
		return nil, classes.Error
	}

	for i := range classes.Data {
		rc, ok := classes.Data[i].(*mqlK8sRuntimeclass)
		if !ok {
			continue
		}
		if rc.Name.Data == name.Data {
			return rc, nil
		}
	}

	// The pod names a class the cluster does not have (it was deleted, or the
	// scan cannot read the kind). That is a real state, not an error.
	k.RuntimeClass.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (k *mqlK8sPod) serviceAccountName() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return spec.ServiceAccountName, nil
}

func (k *mqlK8sPod) serviceAccount() (*mqlK8sServiceaccount, error) {
	spec, err := k.podSpecTyped()
	return serviceAccountFromSpec(k.MqlRuntime, k.Namespace.Data, spec, err, &k.ServiceAccount)
}

func (k *mqlK8sPod) automountServiceAccountToken() (bool, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return false, err
	}
	pod, err := k.getPod()
	if err != nil {
		return false, err
	}
	if _, mirror := pod.Annotations[corev1.MirrorPodAnnotationKey]; mirror {
		// The mirror of a static pod. The kubelet runs static pods without the
		// API server, which leaves mirror pods as they are and mounts no token.
		return false, nil
	}
	return effectiveAutomountServiceAccountToken(k.MqlRuntime, spec, k.Namespace.Data), nil
}

// usesAzureWorkloadIdentity reports the pod's opt-in label. The webhook
// matches the value "true" exactly.
func (k *mqlK8sPod) usesAzureWorkloadIdentity() (bool, error) {
	pod, err := k.getPod()
	if err != nil {
		return false, err
	}
	return pod.GetLabels()[labelAzureWorkloadIdentityUse] == "true", nil
}

func (k *mqlK8sPod) hostNetwork() (bool, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return false, err
	}
	return spec.HostNetwork, nil
}

func (k *mqlK8sPod) podNetwork() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	if spec.PodNetwork == nil {
		return "", nil
	}
	return string(*spec.PodNetwork), nil
}

func (k *mqlK8sPod) hostPID() (bool, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return false, err
	}
	return spec.HostPID, nil
}

func (k *mqlK8sPod) hostIPC() (bool, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return false, err
	}
	return spec.HostIPC, nil
}

func (k *mqlK8sPod) shareProcessNamespace() (bool, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return false, err
	}
	if spec.ShareProcessNamespace == nil {
		return false, nil
	}
	return *spec.ShareProcessNamespace, nil
}

func (k *mqlK8sPod) securityContext() (map[string]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDict(spec.SecurityContext)
}

func (k *mqlK8sPod) dnsPolicy() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return string(spec.DNSPolicy), nil
}

func (k *mqlK8sPod) dnsConfig() (map[string]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDict(spec.DNSConfig)
}

func (k *mqlK8sPod) hostname() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return spec.Hostname, nil
}

func (k *mqlK8sPod) subdomain() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return spec.Subdomain, nil
}

func (k *mqlK8sPod) hostAliases() ([]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return specHostAliases(spec)
}

func (k *mqlK8sPod) restartPolicy() (string, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return "", err
	}
	return string(spec.RestartPolicy), nil
}

func (k *mqlK8sPod) terminationGracePeriodSeconds() (int64, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return 0, err
	}
	if spec.TerminationGracePeriodSeconds == nil {
		k.TerminationGracePeriodSeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *spec.TerminationGracePeriodSeconds, nil
}

func (k *mqlK8sPod) activeDeadlineSeconds() (int64, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return 0, err
	}
	if spec.ActiveDeadlineSeconds == nil {
		k.ActiveDeadlineSeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *spec.ActiveDeadlineSeconds, nil
}

func (k *mqlK8sPod) readinessGates() ([]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(spec.ReadinessGates)
}

func (k *mqlK8sPod) enableServiceLinks() (bool, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return false, err
	}
	if spec.EnableServiceLinks == nil {
		// Defaults to true when unset.
		return true, nil
	}
	return *spec.EnableServiceLinks, nil
}

func (k *mqlK8sPod) imagePullSecrets() ([]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(spec.ImagePullSecrets)
}

func (k *mqlK8sPod) overhead() (map[string]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	if spec.Overhead == nil {
		return map[string]any{}, nil
	}
	out := make(map[string]any, len(spec.Overhead))
	for name, qty := range spec.Overhead {
		out[string(name)] = qty.String()
	}
	return out, nil
}

func (k *mqlK8sPod) os() (map[string]any, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDict(spec.OS)
}

func (k *mqlK8sPod) phase() (string, error) {
	pod, err := k.getPod()
	if err != nil {
		return "", err
	}
	return string(pod.Status.Phase), nil
}

func (k *mqlK8sPod) qosClass() (string, error) {
	pod, err := k.getPod()
	if err != nil {
		return "", err
	}
	return string(pod.Status.QOSClass), nil
}

func (k *mqlK8sPod) podIP() (string, error) {
	pod, err := k.getPod()
	if err != nil {
		return "", err
	}
	return pod.Status.PodIP, nil
}

func (k *mqlK8sPod) podIPs() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	out := make([]any, len(pod.Status.PodIPs))
	for i, ip := range pod.Status.PodIPs {
		out[i] = ip.IP
	}
	return out, nil
}

func (k *mqlK8sPod) hostIP() (string, error) {
	pod, err := k.getPod()
	if err != nil {
		return "", err
	}
	return pod.Status.HostIP, nil
}

func (k *mqlK8sPod) nominatedNodeName() (string, error) {
	pod, err := k.getPod()
	if err != nil {
		return "", err
	}
	return pod.Status.NominatedNodeName, nil
}

func (k *mqlK8sPod) startTime() (*time.Time, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	if pod.Status.StartTime == nil {
		k.StartTime.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t := pod.Status.StartTime.Time
	return &t, nil
}

func (k *mqlK8sPod) conditions() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(pod.Status.Conditions)
}

func (k *mqlK8sPod) extraNodeAllocatableResources() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(pod.Status.ExtraNodeAllocatableResources)
}

func (k *mqlK8sPod) volumeStatuses() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(pod.Status.VolumeStatuses)
}

func (k *mqlK8sPod) reason() (string, error) {
	pod, err := k.getPod()
	if err != nil {
		return "", err
	}
	return pod.Status.Reason, nil
}

func (k *mqlK8sPod) message() (string, error) {
	pod, err := k.getPod()
	if err != nil {
		return "", err
	}
	return pod.Status.Message, nil
}

func (k *mqlK8sPod) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sPod) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// Controller kinds that create pods directly. A pod's owner accessors match the
// controller reference by API group as well as kind, so an object of the same
// kind and name from another API group (an operator's own StatefulSet or Job)
// is not mistaken for the built-in one.
var (
	replicaSetOwner            = ownerKind{group: "apps", kind: "ReplicaSet"}
	statefulSetOwner           = ownerKind{group: "apps", kind: "StatefulSet"}
	daemonSetOwner             = ownerKind{group: "apps", kind: "DaemonSet"}
	jobOwner                   = ownerKind{group: "batch", kind: "Job"}
	replicationControllerOwner = ownerKind{group: "", kind: "ReplicationController"}
)

func statefulSetObject(item any) metav1.Object {
	r, ok := item.(*mqlK8sStatefulset)
	if !ok {
		return nil
	}
	s, err := r.getStatefulSet()
	if err != nil {
		return nil
	}
	return s
}

func daemonSetObject(item any) metav1.Object {
	r, ok := item.(*mqlK8sDaemonset)
	if !ok {
		return nil
	}
	ds, err := r.getDaemonSet()
	if err != nil {
		return nil
	}
	return ds
}

func replicationControllerObject(item any) metav1.Object {
	r, ok := item.(*mqlK8sReplicationcontroller)
	if !ok || r.obj == nil {
		return nil
	}
	return r.obj
}

// controller returns the object of the given kind that controls the pod, or
// nil when the pod has no controller of that kind or it is gone. The pod's
// controller reference must name the owner and, when both carry one, its UID.
func (k *mqlK8sPod) controller(indexName string, list func(*mqlK8s) *plugin.TValue[[]any],
	objOf func(any) metav1.Object, kind ownerKind,
) (any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return controllingObject(root, indexName, func() *plugin.TValue[[]any] { return list(root) }, objOf, kind, pod)
}

func (k *mqlK8sPod) replicaSet() (*mqlK8sReplicaset, error) {
	owner, err := k.controller("replicasets by name", func(r *mqlK8s) *plugin.TValue[[]any] { return r.GetReplicasets() },
		replicaSetObject, replicaSetOwner)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		k.ReplicaSet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return owner.(*mqlK8sReplicaset), nil
}

func (k *mqlK8sPod) statefulSet() (*mqlK8sStatefulset, error) {
	owner, err := k.controller("statefulsets by name", func(r *mqlK8s) *plugin.TValue[[]any] { return r.GetStatefulsets() },
		statefulSetObject, statefulSetOwner)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		k.StatefulSet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return owner.(*mqlK8sStatefulset), nil
}

func (k *mqlK8sPod) daemonSet() (*mqlK8sDaemonset, error) {
	owner, err := k.controller("daemonsets by name", func(r *mqlK8s) *plugin.TValue[[]any] { return r.GetDaemonsets() },
		daemonSetObject, daemonSetOwner)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		k.DaemonSet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return owner.(*mqlK8sDaemonset), nil
}

func (k *mqlK8sPod) job() (*mqlK8sJob, error) {
	owner, err := k.controller("jobs by name", func(r *mqlK8s) *plugin.TValue[[]any] { return r.GetJobs() },
		jobObject, jobOwner)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		k.Job.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return owner.(*mqlK8sJob), nil
}

// deployment returns the Deployment that controls the pod's ReplicaSet, or
// null when the pod has no such ReplicaSet or the ReplicaSet no Deployment.
func (k *mqlK8sPod) deployment() (*mqlK8sDeployment, error) {
	rs := k.GetReplicaSet()
	if rs.Error != nil {
		return nil, rs.Error
	}
	if rs.Data == nil {
		k.Deployment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	d := rs.Data.GetDeployment()
	if d.Error != nil {
		return nil, d.Error
	}
	if d.Data == nil {
		k.Deployment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d.Data, nil
}

// containerStatusUserArgs reads the identity the runtime reports for a
// container's first process. A node that does not report it leaves the fields
// null rather than 0, which would read as root.
func containerStatusUserArgs(user *corev1.ContainerUser) map[string]*llx.RawData {
	if user == nil || user.Linux == nil {
		return map[string]*llx.RawData{
			"userUid":                llx.NilData,
			"userGid":                llx.NilData,
			"userSupplementalGroups": llx.NilData,
		}
	}
	groups := make([]any, 0, len(user.Linux.SupplementalGroups))
	for _, g := range user.Linux.SupplementalGroups {
		groups = append(groups, g)
	}
	return map[string]*llx.RawData{
		"userUid":                llx.IntData(user.Linux.UID),
		"userGid":                llx.IntData(user.Linux.GID),
		"userSupplementalGroups": llx.ArrayData(groups, types.Int),
	}
}

// persistentVolumeClaims resolves the claims the pod's volumes use through the
// namespace/name index over the already-fetched claim list.
func (k *mqlK8sPod) persistentVolumeClaims() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return resolveNamespaced[*mqlK8sPersistentvolumeclaim](
		k.MqlRuntime, k.Namespace.Data, podClaimNames(pod),
		func(x *mqlK8s) *plugin.TValue[[]any] { return x.GetPersistentVolumeClaims() })
}

// resourceClaims resolves the ResourceClaims the pod uses through the
// namespace/name index over the already-fetched claim list.
func (k *mqlK8sPod) resourceClaims() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return resolveNamespaced[*mqlK8sResourceclaim](
		k.MqlRuntime, k.Namespace.Data, podResourceClaimNames(pod),
		func(x *mqlK8s) *plugin.TValue[[]any] { return x.GetResourceClaims() })
}

// podResourceClaimNames returns the ResourceClaims a pod uses: those its spec
// names directly, then those Kubernetes generated for it from a
// ResourceClaimTemplate, which only the status records. A status entry with no
// claim name means no claim was needed.
func podResourceClaimNames(pod *corev1.Pod) []string {
	out := []string{}
	for _, c := range pod.Spec.ResourceClaims {
		if c.ResourceClaimName != nil && *c.ResourceClaimName != "" {
			out = append(out, *c.ResourceClaimName)
		}
	}
	for _, s := range pod.Status.ResourceClaimStatuses {
		if s.ResourceClaimName != nil && *s.ResourceClaimName != "" && !slices.Contains(out, *s.ResourceClaimName) {
			out = append(out, *s.ResourceClaimName)
		}
	}
	return out
}

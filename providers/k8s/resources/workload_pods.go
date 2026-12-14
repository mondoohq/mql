// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// workloadPods returns the pods that belong to a workload: the pods in its
// namespace that match its selector and are not controlled by another object.
//
// Selectors of different controllers can overlap, so a label match alone pulls
// in another controller's pods. A pod whose controller ownerReference names a
// UID outside owners belongs to that other controller and is left out. Pods
// without a controller reference (orphans waiting for adoption, and every pod
// in a manifest) are matched by selector alone. A nil owners set, used when the
// workload itself has no UID (manifests), disables the ownership check.
func workloadPods(runtime *plugin.Runtime, selector *metav1.LabelSelector, namespace string, owners map[types.UID]struct{}) ([]any, error) {
	matched, err := podsMatchingSelector(runtime, selector, namespace)
	if err != nil || owners == nil {
		return matched, err
	}
	out := make([]any, 0, len(matched))
	for _, item := range matched {
		p, ok := item.(*mqlK8sPod)
		if !ok {
			continue
		}
		pod, err := p.getPod()
		if err != nil {
			return nil, err
		}
		if podOwnedBy(pod.GetOwnerReferences(), owners) {
			out = append(out, p)
		}
	}
	return out, nil
}

// podOwnedBy reports whether a pod with the given ownerReferences may belong
// to one of owners: either its controller is one of them, or it has no
// controller at all.
func podOwnedBy(refs []metav1.OwnerReference, owners map[types.UID]struct{}) bool {
	for i := range refs {
		if refs[i].Controller == nil || !*refs[i].Controller {
			continue
		}
		_, ok := owners[refs[i].UID]
		return ok
	}
	return true
}

// directOwners is the owner set of a workload that controls its pods itself
// (ReplicaSet, StatefulSet, DaemonSet, Job). It is nil when the workload has no
// UID, as in a manifest.
func directOwners(uid types.UID) map[types.UID]struct{} {
	if uid == "" {
		return nil
	}
	return map[types.UID]struct{}{uid: {}}
}

// deploymentOwners is the owner set of a Deployment's pods: the ReplicaSets
// the Deployment controls. It is nil when the Deployment has no UID.
func deploymentOwners(runtime *plugin.Runtime, d *appsv1.Deployment) (map[types.UID]struct{}, error) {
	if d.UID == "" {
		return nil, nil
	}
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all := o.(*mqlK8s).GetReplicasets()
	if all.Error != nil {
		return nil, all.Error
	}
	owners := map[types.UID]struct{}{}
	for i := range all.Data {
		r, ok := all.Data[i].(*mqlK8sReplicaset)
		if !ok {
			continue
		}
		rs, err := r.getReplicaSet()
		if err != nil {
			return nil, err
		}
		if rs.Namespace != d.Namespace {
			continue
		}
		if ref := metav1.GetControllerOfNoCopy(rs); ref != nil && ref.UID == d.UID {
			owners[rs.UID] = struct{}{}
		}
	}
	return owners, nil
}

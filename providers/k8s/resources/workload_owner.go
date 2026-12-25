// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// workloadRef names a Kubernetes object by its API kind ("Deployment"),
// namespace and name.
type workloadRef struct {
	kind      string
	namespace string
	name      string
}

// platformID is the platform id discovery gives the object's asset.
func (w workloadRef) platformID(basePlatformId, clusterId string) string {
	return shared.NewWorkloadPlatformId(basePlatformId, clusterId, strings.ToLower(w.kind), w.namespace, w.name, "")
}

// containerAnchorID is the id of the k8s.container (or k8s.initContainer)
// resource of the named container on this object, as getContainers builds it.
func (w workloadRef) containerAnchorID(container string) string {
	return objIdFromFields(w.kind, w.namespace, w.name) + "/" + container
}

// ownerRefsLookup returns the owner references of an object of a kind, and
// false when the object is not known.
type ownerRefsLookup func(kind, namespace, name string) ([]metav1.OwnerReference, bool)

// controllerOf returns the controller among refs when it is one of owners,
// in owners' own API group.
func controllerOf(refs []metav1.OwnerReference, owners []workloadOwner) (string, string, bool) {
	for _, ref := range refs {
		if ref.Controller == nil || !*ref.Controller {
			continue
		}
		gv, err := schema.ParseGroupVersion(ref.APIVersion)
		if err != nil {
			return "", "", false
		}
		for _, o := range owners {
			if o.kind == ref.Kind && o.group == gv.Group && ref.Name != "" {
				return ref.Kind, ref.Name, true
			}
		}
		// An object has at most one controller.
		return "", "", false
	}
	return "", "", false
}

// topLevelOwner is the workload whose asset stands for a pod: the pod's
// controller, followed up one more level from a ReplicaSet to its Deployment
// and from a Job to its CronJob. A pod without a controller discovery models
// is its own owner. The walk stops at the last object it can name: a
// ReplicaSet that is not in the lookup, or has no Deployment, is the owner;
// no name is guessed.
func topLevelOwner(pod metav1.Object, lookup ownerRefsLookup) workloadRef {
	ns := pod.GetNamespace()
	kind, name, ok := controllerOf(pod.GetOwnerReferences(), podOwners)
	if !ok {
		return workloadRef{kind: "Pod", namespace: ns, name: pod.GetName()}
	}
	owner := workloadRef{kind: kind, namespace: ns, name: name}
	var next []workloadOwner
	switch kind {
	case "ReplicaSet":
		next = replicaSetOwners
	case "Job":
		next = jobOwners
	default:
		return owner
	}
	if lookup == nil {
		return owner
	}
	refs, found := lookup(kind, ns, name)
	if !found {
		return owner
	}
	if k, n, ok := controllerOf(refs, next); ok {
		return workloadRef{kind: k, namespace: ns, name: n}
	}
	return owner
}

// podImageRuns returns, per resolved image reference that names a digest, the
// edges from that image to the containers of owner that run it. Containers
// whose status reports no digest (a stopped container, imagePullPolicy:
// Never) and pods without a status give no edge: nothing is guessed from a
// tag in the pod spec.
func podImageRuns(pod *corev1.Pod, owner workloadRef, ownerPlatformID string) map[string][]*inventory.AssetRelationship {
	runs := map[string][]*inventory.AssetRelationship{}
	add := func(statuses []corev1.ContainerStatus, anchorType string) {
		for _, cs := range statuses {
			if cs.Name == "" {
				continue
			}
			_, resolved := ResolveContainerImageFromStatus(cs)
			if _, ok := containerImageDigest(resolved); !ok {
				continue
			}
			edge := inventory.AnchoredEdge(ownerPlatformID, anchorType, owner.containerAnchorID(cs.Name),
				inventory.RelationshipEvidence_RELATIONSHIP_EVIDENCE_RECORDED)
			if edge != nil {
				runs[resolved] = append(runs[resolved], edge)
			}
		}
	}
	add(pod.Status.InitContainerStatuses, inventory.AnchorK8sInitContainer)
	add(pod.Status.ContainerStatuses, inventory.AnchorK8sContainer)
	return runs
}

// addRelationship appends edge to the asset's relationships unless an edge to
// the same parent and anchor is already there: the pods of one workload all
// report the same container.
func addRelationship(asset *inventory.Asset, edge *inventory.AssetRelationship) {
	for _, r := range asset.Relationships {
		if r.GetResourceType() == edge.GetResourceType() && r.GetResourceId() == edge.GetResourceId() &&
			strings.Join(r.GetAsset().GetPlatformIds(), "\x00") == strings.Join(edge.GetAsset().GetPlatformIds(), "\x00") {
			return
		}
	}
	asset.Relationships = append(asset.Relationships, edge)
}

// ownerRefsFromLists looks up ReplicaSets and Jobs in the provider's lists.
// Each list is read only when a pod's controller is of its kind, and once. A
// list that cannot be read leaves the walk at the ReplicaSet or Job.
func ownerRefsFromLists(k8s *mqlK8s) ownerRefsLookup {
	indexes := map[string]map[string][]metav1.OwnerReference{}
	build := func(kind string) map[string][]metav1.OwnerReference {
		var list *plugin.TValue[[]any]
		switch kind {
		case "ReplicaSet":
			list = k8s.GetReplicasets()
		case "Job":
			list = k8s.GetJobs()
		default:
			return nil
		}
		index := map[string][]metav1.OwnerReference{}
		if list.Error != nil {
			log.Debug().Err(list.Error).Str("kind", kind).Msg("k8s> cannot list owners of pods, image relationships stop at the pod's controller")
			return index
		}
		for _, item := range list.Data {
			var obj runtime.Object
			switch o := item.(type) {
			case *mqlK8sReplicaset:
				obj = o.obj
			case *mqlK8sJob:
				obj = o.obj
			}
			if obj == nil {
				continue
			}
			m, err := meta.Accessor(obj)
			if err != nil {
				continue
			}
			index[m.GetNamespace()+"/"+m.GetName()] = m.GetOwnerReferences()
		}
		return index
	}
	return func(kind, namespace, name string) ([]metav1.OwnerReference, bool) {
		index, ok := indexes[kind]
		if !ok {
			index = build(kind)
			indexes[kind] = index
		}
		refs, found := index[namespace+"/"+name]
		return refs, found
	}
}

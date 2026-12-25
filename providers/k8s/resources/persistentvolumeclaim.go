// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type mqlK8sPersistentvolumeclaimInternal struct {
	lock sync.Mutex
	obj  *corev1.PersistentVolumeClaim
}

func (k *mqlK8s) persistentVolumeClaims() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(corev1.SchemeGroupVersion.WithKind("persistentvolumeclaims")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		pvc, ok := resource.(*corev1.PersistentVolumeClaim)
		if !ok {
			return nil, errors.New("not a k8s persistentvolumeclaim")
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.persistentvolumeclaim", map[string]*llx.RawData{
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
		r.(*mqlK8sPersistentvolumeclaim).obj = pvc
		return r, nil
	})
}

func (k *mqlK8sPersistentvolumeclaim) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sPersistentvolumeclaim) spec() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec)
}

func (k *mqlK8sPersistentvolumeclaim) status() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Status)
}

func (k *mqlK8sPersistentvolumeclaim) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sPersistentvolumeclaim(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sPersistentvolumeclaim](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetPersistentVolumeClaims() })
}

func (k *mqlK8sPersistentvolumeclaim) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sPersistentvolumeclaim) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sPersistentvolumeclaim) accessModes() ([]any, error) {
	out := make([]any, len(k.obj.Spec.AccessModes))
	for i, m := range k.obj.Spec.AccessModes {
		out[i] = string(m)
	}
	return out, nil
}

func (k *mqlK8sPersistentvolumeclaim) storageClassName() (string, error) {
	if k.obj.Spec.StorageClassName == nil {
		k.StorageClassName.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *k.obj.Spec.StorageClassName, nil
}

func (k *mqlK8sPersistentvolumeclaim) storageClass() (*mqlK8sStorageclass, error) {
	if k.obj.Spec.StorageClassName == nil || *k.obj.Spec.StorageClassName == "" {
		k.StorageClass.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(k.MqlRuntime, "k8s.storageclass", map[string]*llx.RawData{
		"name": llx.StringData(*k.obj.Spec.StorageClassName),
	})
	if err != nil {
		// StorageClass is cluster-scoped, so it isn't loaded when queried
		// from a namespace-scoped asset, and a referenced StorageClass can
		// genuinely have been deleted. Resolve to null; surface other errors.
		if errors.Is(err, ErrResourceNotFound) {
			k.StorageClass.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return r.(*mqlK8sStorageclass), nil
}

func (k *mqlK8sPersistentvolumeclaim) volumeName() (string, error) {
	return k.obj.Spec.VolumeName, nil
}

func (k *mqlK8sPersistentvolumeclaim) volume() (*mqlK8sPersistentvolume, error) {
	if k.obj.Spec.VolumeName == "" {
		k.Volume.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(k.MqlRuntime, "k8s.persistentvolume", map[string]*llx.RawData{
		"name": llx.StringData(k.obj.Spec.VolumeName),
	})
	if err != nil {
		// PVs are cluster-scoped, so they aren't loaded when queried from a
		// namespace-scoped asset, and the bound PV can legitimately be
		// missing mid-deletion. Resolve to null; surface other errors.
		if errors.Is(err, ErrResourceNotFound) {
			k.Volume.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	pv := r.(*mqlK8sPersistentvolume)
	// A claim can name a volume that is bound to another claim; the claim
	// then stays Pending and the volume is not its own.
	if pv.obj != nil && pv.obj.Spec.ClaimRef != nil && !claimRefMatches(pv.obj.Spec.ClaimRef, k.obj) {
		k.Volume.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pv, nil
}

func (k *mqlK8sPersistentvolumeclaim) volumeMode() (string, error) {
	if k.obj.Spec.VolumeMode == nil {
		return "Filesystem", nil
	}
	return string(*k.obj.Spec.VolumeMode), nil
}

func (k *mqlK8sPersistentvolumeclaim) resources() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec.Resources)
}

func (k *mqlK8sPersistentvolumeclaim) selector() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec.Selector)
}

func (k *mqlK8sPersistentvolumeclaim) dataSource() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec.DataSource)
}

func (k *mqlK8sPersistentvolumeclaim) dataSourceRef() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec.DataSourceRef)
}

func (k *mqlK8sPersistentvolumeclaim) phase() (string, error) {
	return string(k.obj.Status.Phase), nil
}

func (k *mqlK8sPersistentvolumeclaim) capacity() (map[string]any, error) {
	out := make(map[string]any, len(k.obj.Status.Capacity))
	for name, qty := range k.obj.Status.Capacity {
		out[string(name)] = qty.String()
	}
	return out, nil
}

func (k *mqlK8sPersistentvolumeclaim) boundAccessModes() ([]any, error) {
	out := make([]any, len(k.obj.Status.AccessModes))
	for i, m := range k.obj.Status.AccessModes {
		out[i] = string(m)
	}
	return out, nil
}

func (k *mqlK8sPersistentvolumeclaim) conditions() ([]any, error) {
	return convert.JsonToDictSlice(k.obj.Status.Conditions)
}

func (k *mqlK8sPersistentvolumeclaim) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sPersistentvolumeclaim) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// pods returns the pods that mount the claim, read from an index over the
// already-fetched pod list built once per scan.
func (k *mqlK8sPersistentvolumeclaim) pods() ([]any, error) {
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "pods by claim", func() (map[string][]any, error) {
		pods := root.GetPods()
		if pods.Error != nil {
			return nil, pods.Error
		}
		return groupBy(pods.Data, func(p *mqlK8sPod) []string {
			pod, err := p.getPod()
			if err != nil {
				return nil
			}
			return podClaimKeys(pod)
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}

// podClaimKeys returns the namespace/name of every PersistentVolumeClaim a
// pod's volumes use. A generic ephemeral volume uses the claim Kubernetes
// creates for it, named <pod>-<volume>.
func podClaimKeys(pod *corev1.Pod) []string {
	out := []string{}
	for _, name := range podClaimNames(pod) {
		out = append(out, pod.Namespace+"/"+name)
	}
	return out
}

// podClaimNames returns the name of every PersistentVolumeClaim a pod's
// volumes use, in volume order.
func podClaimNames(pod *corev1.Pod) []string {
	out := []string{}
	for _, v := range pod.Spec.Volumes {
		if name := volumeClaimName(v, pod.Name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// claimStorageClass returns the key a claim is listed under in the
// per-StorageClass index: the class it names, if any.
func claimStorageClass(c *corev1.PersistentVolumeClaim) []string {
	if c == nil || c.Spec.StorageClassName == nil || *c.Spec.StorageClassName == "" {
		return nil
	}
	return []string{*c.Spec.StorageClassName}
}

var podOwner = ownerKind{group: "", kind: "Pod"}

func podObject(item any) metav1.Object {
	r, ok := item.(*mqlK8sPod)
	if !ok {
		return nil
	}
	p, err := r.getPod()
	if err != nil {
		return nil
	}
	return p
}

// pod resolves the claim's controlling Pod owner reference, which Kubernetes
// sets on the claim it creates for a generic ephemeral volume.
func (k *mqlK8sPersistentvolumeclaim) pod() (*mqlK8sPod, error) {
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	owner, err := controllingObject(root, "pods by name", func() *plugin.TValue[[]any] { return root.GetPods() },
		podObject, podOwner, k.obj)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		k.Pod.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return owner.(*mqlK8sPod), nil
}

// statefulSet resolves the StatefulSet that created the claim from one of its
// volumeClaimTemplates, scanning only the StatefulSets of the claim's
// namespace from an index over the already-fetched list.
func (k *mqlK8sPersistentvolumeclaim) statefulSet() (*mqlK8sStatefulset, error) {
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "statefulsets by namespace", func() (map[string][]any, error) {
		sets := root.GetStatefulsets()
		if sets.Error != nil {
			return nil, sets.Error
		}
		return groupBy(sets.Data, func(s *mqlK8sStatefulset) []string {
			return []string{s.Namespace.Data}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	candidates := idx[k.obj.Namespace]
	sets := make([]*appsv1.StatefulSet, len(candidates))
	for i, c := range candidates {
		s, err := c.(*mqlK8sStatefulset).getStatefulSet()
		if err != nil {
			return nil, err
		}
		sets[i] = s
	}
	i := claimStatefulSet(k.obj, sets)
	if i < 0 {
		k.StatefulSet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return candidates[i].(*mqlK8sStatefulset), nil
}

// claimStatefulSet returns the index in sets, which share the claim's
// namespace, of the StatefulSet that created the claim, or -1.
//
// An owner reference to a StatefulSet, which the controller adds when a
// persistentVolumeClaimRetentionPolicy deletes claims, decides it. Otherwise
// the controller names each claim <template>-<statefulset>-<ordinal>, so the
// name is matched against every StatefulSet and template. Names such as
// data-web-1-0 can only split one way once the ordinal must be a number, but
// template "a-b" of StatefulSet "c" and template "a" of StatefulSet "b-c" both
// produce a-b-c-0. The controller copies the StatefulSet's selector labels
// onto its claims, so those break the tie; a tie they do not break is no
// match.
func claimStatefulSet(claim *corev1.PersistentVolumeClaim, sets []*appsv1.StatefulSet) int {
	for _, ref := range claim.OwnerReferences {
		gv, err := schema.ParseGroupVersion(ref.APIVersion)
		if err != nil || ref.Kind != statefulSetOwner.kind || gv.Group != statefulSetOwner.group {
			continue
		}
		for i, s := range sets {
			if s.Name == ref.Name && (ref.UID == "" || s.UID == "" || ref.UID == s.UID) {
				return i
			}
		}
		return -1
	}

	matches := []int{}
	for i, s := range sets {
		for _, t := range s.Spec.VolumeClaimTemplates {
			if isStatefulSetClaimName(claim.Name, t.Name, s.Name) {
				matches = append(matches, i)
				break
			}
		}
	}
	if len(matches) == 1 {
		return matches[0]
	}
	labeled := -1
	for _, i := range matches {
		sel := sets[i].Spec.Selector
		if sel == nil || len(sel.MatchLabels) == 0 {
			continue
		}
		if !labels.SelectorFromSet(sel.MatchLabels).Matches(labels.Set(claim.Labels)) {
			continue
		}
		if labeled >= 0 {
			return -1
		}
		labeled = i
	}
	return labeled
}

// isStatefulSetClaimName reports whether name is the claim the StatefulSet
// controller creates for template of statefulSet at some ordinal:
// <template>-<statefulSet>-<ordinal>, with the ordinal written in decimal
// without leading zeros.
func isStatefulSetClaimName(name, template, statefulSet string) bool {
	if template == "" || statefulSet == "" {
		return false
	}
	ordinal, ok := strings.CutPrefix(name, template+"-"+statefulSet+"-")
	if !ok || ordinal == "" || (len(ordinal) > 1 && ordinal[0] == '0') {
		return false
	}
	for _, r := range ordinal {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

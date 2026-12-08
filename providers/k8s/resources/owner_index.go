// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// ownerKind names a controller kind by API group and kind, for example
// apps/Deployment.
type ownerKind struct {
	group string
	kind  string
}

// controllerRef returns obj's controlling owner reference when it is of the
// given kind, or nil.
func controllerRef(obj metav1.Object, owner ownerKind) *metav1.OwnerReference {
	if obj == nil {
		return nil
	}
	ref := metav1.GetControllerOf(obj)
	if ref == nil || ref.Kind != owner.kind || ref.Name == "" {
		return nil
	}
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	if err != nil || gv.Group != owner.group {
		return nil
	}
	return ref
}

// isControlledBy reports whether owner is obj's controller. Both must share a
// namespace and the reference must name the owner. When both carry a UID they
// must agree, so an object left behind by a deleted owner is not attributed to
// a new one of the same name. Manifests usually carry no UIDs.
func isControlledBy(obj metav1.Object, kind ownerKind, owner metav1.Object) bool {
	ref := controllerRef(obj, kind)
	if ref == nil || owner == nil {
		return false
	}
	if obj.GetNamespace() != owner.GetNamespace() || ref.Name != owner.GetName() {
		return false
	}
	if ref.UID != "" && owner.GetUID() != "" {
		return ref.UID == owner.GetUID()
	}
	return true
}

// controlledObjects returns the items of list whose controller is owner. The
// items are indexed by their controller's namespace and name once per scan.
func controlledObjects(root *mqlK8s, indexName string, list func() *plugin.TValue[[]any],
	objOf func(any) metav1.Object, kind ownerKind, owner metav1.Object,
) ([]any, error) {
	idx, err := cachedIndex(root, indexName, func() (map[string][]any, error) {
		items := list()
		if items.Error != nil {
			return nil, items.Error
		}
		return groupBy(items.Data, func(item any) []string {
			obj := objOf(item)
			if ref := controllerRef(obj, kind); ref != nil {
				return []string{obj.GetNamespace() + "/" + ref.Name}
			}
			return nil
		}), nil
	})
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, item := range idx[owner.GetNamespace()+"/"+owner.GetName()] {
		if isControlledBy(objOf(item), kind, owner) {
			out = append(out, item)
		}
	}
	return out, nil
}

// controllingObject returns the item of list that controls obj, or nil when
// obj has no controller of that kind or the controller is not in the list. The
// items are indexed by namespace and name once per scan.
func controllingObject(root *mqlK8s, indexName string, list func() *plugin.TValue[[]any],
	objOf func(any) metav1.Object, kind ownerKind, obj metav1.Object,
) (any, error) {
	ref := controllerRef(obj, kind)
	if ref == nil {
		return nil, nil
	}
	idx, err := cachedIndex(root, indexName, func() (map[string][]any, error) {
		items := list()
		if items.Error != nil {
			return nil, items.Error
		}
		return groupBy(items.Data, func(item any) []string {
			o := objOf(item)
			if o == nil {
				return nil
			}
			return []string{o.GetNamespace() + "/" + o.GetName()}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	for _, item := range idx[obj.GetNamespace()+"/"+ref.Name] {
		if isControlledBy(obj, kind, objOf(item)) {
			return item, nil
		}
	}
	return nil, nil
}

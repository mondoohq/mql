// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func ownedObject(namespace string, refs ...metav1.OwnerReference) metav1.Object {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "child", Namespace: namespace, OwnerReferences: refs}}
}

func ownerObject(namespace, name, uid string) metav1.Object {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, UID: types.UID(uid)}}
}

// Synthetic: only a controller reference of the right group and kind counts.
func TestControllerRef(t *testing.T) {
	kind := ownerKind{group: "apps", kind: "Deployment"}
	controller := true
	cases := []struct {
		name string
		ref  metav1.OwnerReference
		want bool
	}{
		{"controller of the kind", metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", Controller: &controller}, true},
		{"owner but not controller", metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}, false},
		{"other kind", metav1.OwnerReference{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "web", Controller: &controller}, false},
		{"same kind in another group", metav1.OwnerReference{APIVersion: "example.com/v1", Kind: "Deployment", Name: "web", Controller: &controller}, false},
		{"no name", metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Controller: &controller}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := controllerRef(ownedObject("ns", tc.ref), kind)
			assert.Equal(t, tc.want, got != nil)
		})
	}
	assert.Nil(t, controllerRef(nil, kind))
	assert.Nil(t, controllerRef(ownedObject("ns"), kind))
}

// Synthetic: name, namespace and, when both carry one, UID must agree.
func TestIsControlledBy(t *testing.T) {
	kind := ownerKind{group: "apps", kind: "Deployment"}
	controller := true
	ref := func(uid string) metav1.OwnerReference {
		return metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: types.UID(uid), Controller: &controller}
	}
	assert.True(t, isControlledBy(ownedObject("ns", ref("u1")), kind, ownerObject("ns", "web", "u1")))
	assert.False(t, isControlledBy(ownedObject("ns", ref("u1")), kind, ownerObject("ns", "web", "u2")), "recreated owner with the same name")
	assert.True(t, isControlledBy(ownedObject("ns", ref("")), kind, ownerObject("ns", "web", "u1")), "reference without a UID")
	assert.True(t, isControlledBy(ownedObject("ns", ref("u1")), kind, ownerObject("ns", "web", "")), "owner without a UID")
	assert.False(t, isControlledBy(ownedObject("ns", ref("u1")), kind, ownerObject("other", "web", "u1")), "other namespace")
	assert.False(t, isControlledBy(ownedObject("ns", ref("u1")), kind, ownerObject("ns", "api", "u1")), "other name")
	assert.False(t, isControlledBy(ownedObject("ns", ref("u1")), kind, nil))
}

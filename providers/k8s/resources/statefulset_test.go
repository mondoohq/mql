// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestVolumeClaimTemplateArgs(t *testing.T) {
	// Synthetic: the common `data` template name used by two StatefulSets in
	// one namespace, next to a real claim called `data`.
	tmpl := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data"}}

	web := volumeClaimTemplateArgs("statefulset:shop:web", "shop", tmpl)
	db := volumeClaimTemplateArgs("statefulset:shop:db", "shop", tmpl)

	assert.Equal(t, "statefulset:shop:web/volumeClaimTemplates/data", web["id"].Value)
	assert.NotEqual(t, web["id"].Value, db["id"].Value)
	assert.NotEqual(t, objIdFromFields("PersistentVolumeClaim", "shop", "data"), web["id"].Value)

	assert.Equal(t, "data", web["name"].Value)
	assert.Equal(t, "shop", web["namespace"].Value)
	assert.Equal(t, "PersistentVolumeClaim", web["kind"].Value)
	assert.Equal(t, "", web["uid"].Value)
	// A template was never created, so created is null rather than year 1.
	assert.Nil(t, web["created"].Value)
}

func TestVolumeClaimTemplateObj(t *testing.T) {
	// Measured: minikube, Kubernetes v1.37.0, 2026-12-03. The stored template
	// of a StatefulSet created without a status carries status.phase Pending.
	stored := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data", Labels: map[string]string{"tier": "db"}},
		Spec:       corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}

	got := volumeClaimTemplateObj(stored)
	assert.Equal(t, corev1.PersistentVolumeClaimPhase(""), got.Status.Phase)
	assert.Equal(t, "data", got.Name)
	assert.Equal(t, map[string]string{"tier": "db"}, got.Labels)
	assert.Equal(t, []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}, got.Spec.AccessModes)
	// The StatefulSet's own object keeps its template untouched.
	assert.Equal(t, corev1.ClaimPending, stored.Status.Phase)
}

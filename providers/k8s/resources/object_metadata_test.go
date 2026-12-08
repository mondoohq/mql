// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestK8sFinalizers(t *testing.T) {
	// Synthetic: a namespace held by the kubernetes finalizer plus a custom one.
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:       "app",
		Finalizers: []string{"kubernetes", "example.com/cleanup"},
	}}
	got, err := k8sFinalizers(ns)
	require.NoError(t, err)
	assert.Equal(t, []any{"kubernetes", "example.com/cleanup"}, got)

	// Synthetic: no finalizers reads as an empty list, not null.
	got, err = k8sFinalizers(&corev1.ConfigMap{})
	require.NoError(t, err)
	assert.Equal(t, []any{}, got)

	_, err = k8sFinalizers("not an object")
	assert.Error(t, err)
}

func TestK8sDeletionTimestamp(t *testing.T) {
	// Synthetic: an object that is not being deleted reports null.
	var field plugin.TValue[*time.Time]
	got, err := k8sDeletionTimestamp(&field, &corev1.Pod{})
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)

	// Synthetic: an object stuck in deletion reports the requested time.
	when := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		DeletionTimestamp: &metav1.Time{Time: when},
		Finalizers:        []string{"example.com/hold"},
	}}
	field = plugin.TValue[*time.Time]{}
	got, err = k8sDeletionTimestamp(&field, pod)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.True(t, when.Equal(*got))
	assert.Equal(t, plugin.State(0), field.State&plugin.StateIsNull)
}

func TestK8sGeneration(t *testing.T) {
	// Synthetic: an object whose desired state changed twice after creation.
	got, err := k8sGeneration(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Generation: 3}})
	require.NoError(t, err)
	assert.Equal(t, int64(3), got)

	// Synthetic: kinds without generation tracking report 0.
	got, err = k8sGeneration(&corev1.ConfigMap{})
	require.NoError(t, err)
	assert.Equal(t, int64(0), got)
}

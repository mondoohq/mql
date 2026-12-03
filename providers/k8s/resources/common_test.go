// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"

	corev1 "k8s.io/api/core/v1"
)

// setStructuredErrors switches the ADR 046 structured-errors feature for one
// test, as the SDK does on Connect.
func setStructuredErrors(t *testing.T, on bool) {
	features := mql.Features{byte(mql.ResourceContext)}
	if on {
		features = append(features, byte(mql.StructuredErrors))
	}
	plugin.ReadFeatures([]byte(features))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

func TestIsListRefusal(t *testing.T) {
	assert.True(t, isListRefusal(refusedPodList()))
	assert.False(t, isListRefusal(nil))
	assert.False(t, isListRefusal(ErrResourceNotFound))
}

func TestResourceId(t *testing.T) {
	t.Run("namespaced resource", func(t *testing.T) {
		pod := corev1.Pod{
			Name:       "nginx",
			Namespace:  "test123",
			Kind:       "Pod",
			APIVersion: "v1",
		}

		id := objIdFromFields(pod.Kind, pod.Namespace, pod.Name)

		assert.NotEmpty(t, id)
		assert.Equal(t, "pod:test123:nginx", id)
	})

	t.Run("non-namespaced resource", func(t *testing.T) {
		ns := corev1.Namespace{
			Name:       "nginx",
			Kind:       "Namespace",
			APIVersion: "v1",
		}

		id := objIdFromFields(ns.Kind, ns.Namespace, ns.Name)

		assert.NotEmpty(t, id)
		assert.Equal(t, "namespace:nginx", id)
	})
}

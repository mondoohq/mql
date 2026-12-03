// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func TestK8sConfigmapImmutable(t *testing.T) {
	cases := []struct {
		name      string
		immutable *bool
		want      bool
	}{
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03 (immutable: true).
		{"set true", boolPtr(true), true},
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03 (immutable: false).
		{"set false", boolPtr(false), false},
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03 (field absent).
		{"unset", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &mqlK8sConfigmap{}
			r.obj = &corev1.ConfigMap{Immutable: tc.immutable}
			got, err := r.immutable()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

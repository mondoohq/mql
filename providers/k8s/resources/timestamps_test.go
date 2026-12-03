// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/types"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCreationTimestampData(t *testing.T) {
	// Synthetic: an object without creationTimestamp, as in a manifest.
	t.Run("zero is null", func(t *testing.T) {
		d := creationTimestampData(metav1.Time{})
		assert.Nil(t, d.Value)
		assert.Equal(t, types.Nil, d.Type)
	})

	// Measured: creationTimestamp of the default namespace on minikube,
	// Kubernetes v1.37.0, 2026-12-03 (kubectl get ns default).
	t.Run("set timestamp is kept", func(t *testing.T) {
		want := time.Date(2026, 12, 2, 14, 41, 8, 0, time.UTC)
		d := creationTimestampData(metav1.NewTime(want))
		require.Equal(t, types.Time, d.Type)
		assert.True(t, want.Equal(*d.Value.(*time.Time)))
	})
}

// Synthetic: the workload-security fixture is a manifest without any
// creationTimestamp, so created must read as null rather than 0001-01-01.
func TestCreatedIsNullForManifestObjects(t *testing.T) {
	k8s := workloadSecurityK8s(t)
	d := deploymentByName(t, k8s, "hardened")
	created := d.GetCreated()
	require.NoError(t, created.Error)
	assert.Nil(t, created.Data)
}

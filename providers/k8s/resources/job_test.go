// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/utils/ptr"
)

func TestJobCompletions(t *testing.T) {
	tests := []struct {
		name        string
		completions *int32
		parallelism *int32
		want        int64
		null        bool
	}{
		// Measured: minikube, Kubernetes 1.37.0, 2026-12-03. A job created with
		// parallelism 3 and no completions keeps completions unset.
		{name: "work queue", parallelism: ptr.To[int32](3), null: true},
		// Synthetic: neither set, as in a manifest; the API server defaults both to 1.
		{name: "non-parallel", want: 1},
		// Synthetic: fixed completion count.
		{name: "fixed count", completions: ptr.To[int32](5), parallelism: ptr.To[int32](2), want: 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			job := &mqlK8sJob{}
			job.obj = &batchv1.Job{Spec: batchv1.JobSpec{Completions: tt.completions, Parallelism: tt.parallelism}}

			got, err := job.completions()
			require.NoError(t, err)
			if tt.null {
				assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, job.Completions.State)
				return
			}
			assert.Equal(t, tt.want, got)
			assert.Zero(t, job.Completions.State&plugin.StateIsNull)
		})
	}
}

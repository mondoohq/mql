// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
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

// Synthetic: a Job resolves the CronJob that controls it, by UID when both
// carry one, and null when nothing controls it.
func TestJobCronJob(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/job_cronjob.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := map[string]string{ // job -> controlling CronJob, empty for null
		"nightly-1":                    "nightly",
		"nightly-2":                    "nightly",
		"no-uid-1":                     "no-uid",
		"nightly-from-deleted-cronjob": "",
		"other-cronjob-without-uid":    "",
		"manual":                       "",
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.job", map[string]*llx.RawData{
				"name":      llx.StringData(name),
				"namespace": llx.StringData("team-a"),
			})
			require.NoError(t, err)
			cj := obj.(*mqlK8sJob).GetCronJob()
			require.NoError(t, cj.Error)
			if want == "" {
				assert.Nil(t, cj.Data)
				assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, cj.State)
				return
			}
			require.NotNil(t, cj.Data)
			assert.Equal(t, want, cj.Data.Name.Data)
		})
	}
}

// TestJobPodFailurePolicyRules checks the rules of spec.podFailurePolicy.
// Synthetic: testdata/job_cronjob.yaml, job "manual", one named exit-code rule
// and one unnamed pod-condition rule; no cluster showed this.
func TestJobPodFailurePolicyRules(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/job_cronjob.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	rulesOf := func(name string) []any {
		obj, err := NewResource(runtime, "k8s.job", map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("team-a"),
		})
		require.NoError(t, err)
		rules := obj.(*mqlK8sJob).GetPodFailurePolicyRules()
		require.NoError(t, rules.Error)
		return rules.Data
	}

	rules := rulesOf("manual")
	require.Len(t, rules, 2)

	first := rules[0].(*mqlK8sJobPodFailurePolicyRule)
	assert.Equal(t, "config-error", first.Name.Data)
	assert.Equal(t, int64(0), first.Index.Data)
	assert.Equal(t, "FailJob", first.Action.Data)
	assert.Equal(t, "c", first.OnExitCodesContainerName.Data)
	assert.Equal(t, "In", first.OnExitCodesOperator.Data)
	assert.Equal(t, []any{int64(42), int64(43)}, first.OnExitCodesValues.Data)
	assert.Empty(t, first.OnPodConditions.Data)

	second := rules[1].(*mqlK8sJobPodFailurePolicyRule)
	assert.NotZero(t, second.Name.State&plugin.StateIsNull, "unnamed rule")
	assert.Equal(t, int64(1), second.Index.Data)
	assert.Equal(t, "Ignore", second.Action.Data)
	assert.NotZero(t, second.OnExitCodesContainerName.State&plugin.StateIsNull)
	assert.Equal(t, "", second.OnExitCodesOperator.Data)
	assert.Equal(t, map[string]any{"DisruptionTarget": "True"}, second.OnPodConditions.Data)

	assert.Empty(t, rulesOf("nightly-1"), "job without a policy")
}

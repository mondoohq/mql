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
	autoscalingv2 "k8s.io/api/autoscaling/v2"
)

const workloadPoliciesFixture = "testdata/workload_hpa_pdb.yaml"

func workloadPoliciesResource(t *testing.T, runtime *plugin.Runtime, resource, name string) plugin.Resource {
	t.Helper()
	obj, err := NewResource(runtime, resource, map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData("team-a"),
	})
	require.NoError(t, err)
	return obj
}

func k8sObjectNames[T K8sObject](t *testing.T, list *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, list.Error)
	out := []string{}
	for _, item := range list.Data {
		out = append(out, item.(T).GetName().Data)
	}
	return out
}

// Synthetic: an autoscaler belongs to the workload its scaleTargetRef names by
// API group, kind and name in its own namespace. kruise-db targets a custom
// StatefulSet named db, legacy-web a Deployment through the extensions group.
func TestWorkloadHorizontalPodAutoscalers(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})

	web := workloadPoliciesResource(t, runtime, "k8s.deployment", "web").(*mqlK8sDeployment)
	assert.ElementsMatch(t, []string{"web", "legacy-web"}, k8sObjectNames[*mqlK8sHorizontalpodautoscaler](t, web.GetHorizontalPodAutoscalers()))

	db := workloadPoliciesResource(t, runtime, "k8s.statefulset", "db").(*mqlK8sStatefulset)
	assert.ElementsMatch(t, []string{"db"}, k8sObjectNames[*mqlK8sHorizontalpodautoscaler](t, db.GetHorizontalPodAutoscalers()))

	bare := workloadPoliciesResource(t, runtime, "k8s.replicaset", "bare").(*mqlK8sReplicaset)
	assert.Empty(t, k8sObjectNames[*mqlK8sHorizontalpodautoscaler](t, bare.GetHorizontalPodAutoscalers()))
}

// Synthetic: the scale target accessors resolve only a built-in workload.
func TestHorizontalPodAutoscalerScaleTarget(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})

	db := workloadPoliciesResource(t, runtime, "k8s.horizontalpodautoscaler", "db").(*mqlK8sHorizontalpodautoscaler)
	ss := db.GetScaleTargetStatefulSet()
	require.NoError(t, ss.Error)
	require.NotNil(t, ss.Data)
	assert.Equal(t, "db", ss.Data.Name.Data)

	kruise := workloadPoliciesResource(t, runtime, "k8s.horizontalpodautoscaler", "kruise-db").(*mqlK8sHorizontalpodautoscaler)
	ss = kruise.GetScaleTargetStatefulSet()
	require.NoError(t, ss.Error)
	assert.Nil(t, ss.Data)
	assert.True(t, ss.State&plugin.StateIsNull != 0)

	legacy := workloadPoliciesResource(t, runtime, "k8s.horizontalpodautoscaler", "legacy-web").(*mqlK8sHorizontalpodautoscaler)
	d := legacy.GetScaleTargetDeployment()
	require.NoError(t, d.Error)
	require.NotNil(t, d.Data)
	assert.Equal(t, "web", d.Data.Name.Data)
}

// Synthetic: which scaleTargetRef API groups name a built-in workload.
func TestScaleTargetIsBuiltin(t *testing.T) {
	cases := []struct {
		apiVersion, kind string
		want             bool
	}{
		{"apps/v1", "Deployment", true},
		{"apps/v1", "StatefulSet", true},
		{"apps/v1", "ReplicaSet", true},
		{"extensions/v1beta1", "Deployment", true},
		{"extensions/v1beta1", "ReplicaSet", true},
		{"extensions/v1beta1", "StatefulSet", false},
		{"apps.kruise.io/v1beta1", "StatefulSet", false},
		{"apps.kruise.io/v1alpha1", "Deployment", false},
		{"v1", "ReplicaSet", false},
		{"", "Deployment", true},
		{"a/b/c", "Deployment", true},
		{"apps/v1", "ReplicationController", false},
	}
	for _, tc := range cases {
		ref := autoscalingv2.CrossVersionObjectReference{APIVersion: tc.apiVersion, Kind: tc.kind, Name: "x"}
		assert.Equal(t, tc.want, scaleTargetIsBuiltin(ref), "%s %s", tc.apiVersion, tc.kind)
	}
}

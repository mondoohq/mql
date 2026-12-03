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
// kind and name in its own namespace.
func TestWorkloadHorizontalPodAutoscalers(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})

	web := workloadPoliciesResource(t, runtime, "k8s.deployment", "web").(*mqlK8sDeployment)
	assert.ElementsMatch(t, []string{"web"}, k8sObjectNames[*mqlK8sHorizontalpodautoscaler](t, web.GetHorizontalPodAutoscalers()))

	db := workloadPoliciesResource(t, runtime, "k8s.statefulset", "db").(*mqlK8sStatefulset)
	assert.ElementsMatch(t, []string{"db"}, k8sObjectNames[*mqlK8sHorizontalpodautoscaler](t, db.GetHorizontalPodAutoscalers()))

	bare := workloadPoliciesResource(t, runtime, "k8s.replicaset", "bare").(*mqlK8sReplicaset)
	assert.Empty(t, k8sObjectNames[*mqlK8sHorizontalpodautoscaler](t, bare.GetHorizontalPodAutoscalers()))
}

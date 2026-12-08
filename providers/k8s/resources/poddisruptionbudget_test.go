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
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	policyv1beta1 "k8s.io/api/policy/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Synthetic: policy/v1 selector semantics.
func TestPdbSelects(t *testing.T) {
	podLabels := map[string]string{"app": "web", "tier": "frontend"}
	withSelector := func(sel *metav1.LabelSelector) *policyv1.PodDisruptionBudget {
		return &policyv1.PodDisruptionBudget{Spec: policyv1.PodDisruptionBudgetSpec{Selector: sel}}
	}
	assert.True(t, pdbSelects(withSelector(&metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}), podLabels))
	assert.False(t, pdbSelects(withSelector(&metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}), podLabels))
	assert.True(t, pdbSelects(withSelector(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"frontend"}},
	}}), podLabels))
	assert.False(t, pdbSelects(withSelector(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "tier", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"frontend"}},
	}}), podLabels))
	assert.True(t, pdbSelects(withSelector(&metav1.LabelSelector{}), podLabels), "empty selector selects every pod")
	assert.False(t, pdbSelects(withSelector(nil), podLabels), "missing selector selects none")
	assert.False(t, pdbSelects(withSelector(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "tier", Operator: "Bogus"},
	}}), podLabels), "invalid selector selects none")
	assert.False(t, pdbSelects(nil, podLabels))
}

// Synthetic: a workload is covered by the budgets in its namespace whose
// selector matches its pod template labels. The policy/v1beta1 budget
// legacy-empty has an empty selector, which selects no pods in that version.
func TestWorkloadPodDisruptionBudgets(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})

	web := workloadPoliciesResource(t, runtime, "k8s.deployment", "web").(*mqlK8sDeployment)
	assert.ElementsMatch(t, []string{"web-by-label", "frontend-by-expression", "whole-namespace", "legacy-web"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, web.GetPodDisruptionBudgets()))

	db := workloadPoliciesResource(t, runtime, "k8s.statefulset", "db").(*mqlK8sStatefulset)
	assert.ElementsMatch(t, []string{"whole-namespace"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, db.GetPodDisruptionBudgets()))

	bare := workloadPoliciesResource(t, runtime, "k8s.replicaset", "bare").(*mqlK8sReplicaset)
	assert.ElementsMatch(t, []string{"whole-namespace"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, bare.GetPodDisruptionBudgets()))
}

func podKeys(t *testing.T, list *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, list.Error)
	out := []string{}
	for _, item := range list.Data {
		p := item.(*mqlK8sPod)
		out = append(out, p.Namespace.Data+"/"+p.Name.Data)
	}
	return out
}

// Synthetic: DaemonSets, Jobs and ReplicationControllers are matched by their
// pod template labels like the other workloads.
func TestMoreWorkloadPodDisruptionBudgets(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})

	agent := workloadPoliciesResource(t, runtime, "k8s.daemonset", "agent").(*mqlK8sDaemonset)
	assert.ElementsMatch(t, []string{"frontend-by-expression", "whole-namespace"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, agent.GetPodDisruptionBudgets()))

	migrate := workloadPoliciesResource(t, runtime, "k8s.job", "migrate").(*mqlK8sJob)
	assert.ElementsMatch(t, []string{"whole-namespace"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, migrate.GetPodDisruptionBudgets()))

	rc := workloadPoliciesResource(t, runtime, "k8s.replicationcontroller", "legacy-rc").(*mqlK8sReplicationcontroller)
	assert.ElementsMatch(t, []string{"web-by-label", "whole-namespace", "legacy-web"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, rc.GetPodDisruptionBudgets()))

	// Synthetic: a ReplicationController without a pod template has no pods to cover.
	empty := &mqlK8sReplicationcontroller{MqlRuntime: runtime}
	empty.obj = &corev1.ReplicationController{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a"}}
	got, err := empty.podDisruptionBudgets()
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Synthetic: a budget covers the pods of its namespace that its selector
// matches. A missing selector and a policy/v1beta1 empty selector cover none,
// a policy/v1 empty selector covers every pod in the namespace, and the pods
// of the same name in team-b are never covered by a team-a budget.
func TestPodDisruptionBudgetPods(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := []struct {
		namespace, name string
		want            []string
	}{
		{"team-a", "web-by-label", []string{"team-a/web-1"}},
		{"team-a", "frontend-by-expression", []string{"team-a/web-1"}},
		{"team-a", "whole-namespace", []string{"team-a/web-1", "team-a/db-0"}},
		{"team-a", "no-selector", []string{}},
		{"team-a", "legacy-empty", []string{}},
		{"team-a", "legacy-web", []string{"team-a/web-1"}},
		{"team-b", "whole-other-namespace", []string{"team-b/web-1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.poddisruptionbudget", map[string]*llx.RawData{
				"name":      llx.StringData(c.name),
				"namespace": llx.StringData(c.namespace),
			})
			require.NoError(t, err)
			assert.ElementsMatch(t, c.want, podKeys(t, obj.(*mqlK8sPoddisruptionbudget).GetPods()))
		})
	}
}

// Synthetic: a pod lists every budget that covers it, which is how a pod with
// more than one budget (whose eviction the API refuses) shows up.
func TestPodPodDisruptionBudgets(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := []struct {
		namespace, name string
		want            []string
	}{
		{"team-a", "web-1", []string{"web-by-label", "frontend-by-expression", "whole-namespace", "legacy-web"}},
		{"team-a", "db-0", []string{"whole-namespace"}},
		{"team-b", "web-1", []string{"whole-other-namespace"}},
	}
	for _, c := range cases {
		t.Run(c.namespace+"/"+c.name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
				"name":      llx.StringData(c.name),
				"namespace": llx.StringData(c.namespace),
			})
			require.NoError(t, err)
			assert.ElementsMatch(t, c.want,
				k8sObjectNames[*mqlK8sPoddisruptionbudget](t, obj.(*mqlK8sPod).GetPodDisruptionBudgets()))
		})
	}
}

// Synthetic: the policy/v1beta1 selector conversion of the API server
// (pkg/apis/policy/v1beta1/conversion.go).
func TestV1beta1SelectorToV1(t *testing.T) {
	assert.Nil(t, v1beta1SelectorToV1(nil))

	none := v1beta1SelectorToV1(&metav1.LabelSelector{})
	assert.Equal(t, &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: pdbV1beta1Label, Operator: metav1.LabelSelectorOpExists},
	}}, none)
	podLabels := map[string]string{"app": "web"}
	assert.False(t, pdbSelects(&policyv1.PodDisruptionBudget{Spec: policyv1.PodDisruptionBudgetSpec{Selector: none}}, podLabels),
		"empty v1beta1 selector selects no pods")

	all := v1beta1SelectorToV1(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: pdbV1beta1Label, Operator: metav1.LabelSelectorOpDoesNotExist},
	}})
	assert.Equal(t, &metav1.LabelSelector{}, all)

	mixed := v1beta1SelectorToV1(&metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "web"},
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: pdbV1beta1Label, Operator: metav1.LabelSelectorOpExists},
			{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"frontend"}},
		},
	})
	assert.Equal(t, &metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "web"},
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"frontend"}},
		},
	}, mixed)
}

// Synthetic: a policy/v1beta1 budget keeps its spec and status as policy/v1.
func TestPolicyV1DisruptionBudget(t *testing.T) {
	policy := policyv1beta1.AlwaysAllow
	minAvailable := intstr.FromString("50%")
	in := &policyv1beta1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: "team-a"},
		Spec: policyv1beta1.PodDisruptionBudgetSpec{
			MinAvailable:               &minAvailable,
			Selector:                   &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			UnhealthyPodEvictionPolicy: &policy,
		},
		Status: policyv1beta1.PodDisruptionBudgetStatus{
			ObservedGeneration: 3, DisruptionsAllowed: 1, CurrentHealthy: 4, DesiredHealthy: 3, ExpectedPods: 5,
		},
	}
	out, err := policyV1DisruptionBudget(in)
	require.NoError(t, err)
	assert.Equal(t, "old", out.Name)
	assert.Equal(t, &minAvailable, out.Spec.MinAvailable)
	assert.Nil(t, out.Spec.MaxUnavailable)
	assert.Equal(t, map[string]string{"app": "web"}, out.Spec.Selector.MatchLabels)
	require.NotNil(t, out.Spec.UnhealthyPodEvictionPolicy)
	assert.Equal(t, policyv1.AlwaysAllow, *out.Spec.UnhealthyPodEvictionPolicy)
	assert.Equal(t, policyv1.PodDisruptionBudgetStatus{
		ObservedGeneration: 3, DisruptionsAllowed: 1, CurrentHealthy: 4, DesiredHealthy: 3, ExpectedPods: 5,
	}, out.Status)

	_, err = policyV1DisruptionBudget(&corev1.Pod{})
	assert.Error(t, err)
}

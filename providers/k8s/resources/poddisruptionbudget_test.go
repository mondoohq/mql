// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
// selector matches its pod template labels.
func TestWorkloadPodDisruptionBudgets(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(workloadPoliciesFixture), map[string]string{shared.OPTION_NAMESPACE: ""})

	web := workloadPoliciesResource(t, runtime, "k8s.deployment", "web").(*mqlK8sDeployment)
	assert.ElementsMatch(t, []string{"web-by-label", "frontend-by-expression", "whole-namespace"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, web.GetPodDisruptionBudgets()))

	db := workloadPoliciesResource(t, runtime, "k8s.statefulset", "db").(*mqlK8sStatefulset)
	assert.ElementsMatch(t, []string{"whole-namespace"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, db.GetPodDisruptionBudgets()))

	bare := workloadPoliciesResource(t, runtime, "k8s.replicaset", "bare").(*mqlK8sReplicaset)
	assert.ElementsMatch(t, []string{"whole-namespace"},
		k8sObjectNames[*mqlK8sPoddisruptionbudget](t, bare.GetPodDisruptionBudgets()))
}

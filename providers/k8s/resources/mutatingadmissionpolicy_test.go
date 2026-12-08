// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestDecodeAdmissionObject(t *testing.T) {
	typed := &admissionregistrationv1.MutatingAdmissionPolicy{}
	got, err := decodeAdmissionObject[admissionregistrationv1.MutatingAdmissionPolicy](typed)
	require.NoError(t, err)
	assert.Same(t, typed, got)

	// Synthetic: a v1beta1 object arrives unstructured and decodes into the
	// v1 type, which shares its wire format.
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1beta1",
		"kind":       "MutatingAdmissionPolicy",
		"metadata":   map[string]any{"name": "beta"},
		"spec": map[string]any{
			"failurePolicy":      "Ignore",
			"reinvocationPolicy": "Never",
			"mutations": []any{map[string]any{
				"patchType": "JSONPatch",
				"jsonPatch": map[string]any{"expression": "[]"},
			}},
		},
	}}
	got, err = decodeAdmissionObject[admissionregistrationv1.MutatingAdmissionPolicy](u)
	require.NoError(t, err)
	assert.Equal(t, "beta", got.Name)
	require.NotNil(t, got.Spec.FailurePolicy)
	assert.Equal(t, admissionregistrationv1.Ignore, *got.Spec.FailurePolicy)
	assert.Equal(t, admissionregistrationv1.NeverReinvocationPolicy, got.Spec.ReinvocationPolicy)
	require.Len(t, got.Spec.Mutations, 1)
	assert.Equal(t, "[]", got.Spec.Mutations[0].JSONPatch.Expression)

	_, err = decodeAdmissionObject[admissionregistrationv1.MutatingAdmissionPolicy](&corev1.Pod{})
	assert.Error(t, err)
}

func mutatingPolicies(t *testing.T) (map[string]*mqlK8sAdmissionMutatingadmissionpolicy, map[string]*mqlK8sAdmissionMutatingadmissionpolicybinding) {
	t.Helper()
	runtime := newManifestRuntime(t, "./testdata/mutatingadmissionpolicy.yaml")
	obj, err := NewResource(runtime, "k8s", nil)
	require.NoError(t, err)
	k := obj.(*mqlK8s)

	policies := k.GetMutatingAdmissionPolicies()
	require.NoError(t, policies.Error)
	byName := map[string]*mqlK8sAdmissionMutatingadmissionpolicy{}
	for _, p := range policies.Data {
		byName[p.(*mqlK8sAdmissionMutatingadmissionpolicy).Name.Data] = p.(*mqlK8sAdmissionMutatingadmissionpolicy)
	}

	bindings := k.GetMutatingAdmissionPolicyBindings()
	require.NoError(t, bindings.Error)
	bByName := map[string]*mqlK8sAdmissionMutatingadmissionpolicybinding{}
	for _, b := range bindings.Data {
		bByName[b.(*mqlK8sAdmissionMutatingadmissionpolicybinding).Name.Data] = b.(*mqlK8sAdmissionMutatingadmissionpolicybinding)
	}
	return byName, bByName
}

func TestMutatingAdmissionPolicyManifest(t *testing.T) {
	policies, bindings := mutatingPolicies(t)
	require.Len(t, policies, 3)
	require.Len(t, bindings, 3)

	p := policies["mqlv-map-add-label"]
	require.NotNil(t, p)
	assert.Equal(t, "Fail", p.FailurePolicy.Data)
	assert.Equal(t, "IfNeeded", p.ReinvocationPolicy.Data)
	mutations, err := p.mutations()
	require.NoError(t, err)
	require.Len(t, mutations, 1)
	assert.Equal(t, "ApplyConfiguration", mutations[0].(map[string]any)["patchType"])

	b, err := p.bindings()
	require.NoError(t, err)
	require.Len(t, b, 1)
	assert.Equal(t, "mqlv-map-add-label", b[0].(*mqlK8sAdmissionMutatingadmissionpolicybinding).Name.Data)

	beta := policies["beta-sidecar"]
	require.NotNil(t, beta)
	assert.Equal(t, "Ignore", beta.FailurePolicy.Data)
	assert.Equal(t, "", beta.ReinvocationPolicy.Data)
	b, err = beta.bindings()
	require.NoError(t, err)
	assert.Len(t, b, 1)

	// Synthetic: an unset failurePolicy reads as Fail, the API server default.
	def := policies["default-failure-policy"]
	require.NotNil(t, def)
	assert.Equal(t, "Fail", def.FailurePolicy.Data)
}

func TestMutatingAdmissionPolicyBindingPolicy(t *testing.T) {
	_, bindings := mutatingPolicies(t)

	pol, err := bindings["mqlv-map-add-label"].policy()
	require.NoError(t, err)
	require.NotNil(t, pol)
	assert.Equal(t, "mqlv-map-add-label", pol.Name.Data)

	orphan := bindings["mqlv-map-orphan"]
	pol, err = orphan.policy()
	require.NoError(t, err)
	assert.Nil(t, pol)

	// Measured: the bindings set neither paramRef nor matchResources, which
	// reads null rather than an empty dict.
	ref, err := orphan.paramRef()
	require.NoError(t, err)
	assert.Nil(t, ref)
	match, err := orphan.matchResources()
	require.NoError(t, err)
	assert.Nil(t, match)
}

func TestMutatingAdmissionPolicyParamKindUnset(t *testing.T) {
	policies, _ := mutatingPolicies(t)
	pk, err := policies["mqlv-map-add-label"].paramKind()
	require.NoError(t, err)
	assert.Nil(t, pk)
}

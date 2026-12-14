// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Measured: minikube, Kubernetes v1.37.0, 2026-12-03: `kubectl get crd -o json`
// of a definition with a Webhook conversion strategy and a deprecated version,
// with managedFields, annotations and status conditions removed.
func loadMeasuredCRD(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	raw, err := os.ReadFile("testdata/crd-webhook-conversion.json")
	require.NoError(t, err)
	u := &unstructured.Unstructured{}
	require.NoError(t, json.Unmarshal(raw, &u.Object))
	return u
}

func TestDecodeCRDFromUnstructured(t *testing.T) {
	crd, err := decodeCRD(loadMeasuredCRD(t))
	require.NoError(t, err)

	assert.Equal(t, "crd.mqlv.example.com", crd.Spec.Group)
	assert.Equal(t, "Gadget", crd.Spec.Names.Kind)
	assert.Equal(t, "GadgetList", crd.Spec.Names.ListKind)
	assert.Equal(t, []string{"gdg"}, crd.Spec.Names.ShortNames)
	assert.Equal(t, apiextensionsv1.NamespaceScoped, crd.Spec.Scope)
	assert.Equal(t, []string{"v1"}, crd.Status.StoredVersions)
	require.Len(t, crd.Spec.Versions, 2)
	assert.True(t, crd.Spec.Versions[1].Deprecated)
}

func TestDecodeCRDRejectsOtherTypes(t *testing.T) {
	_, err := decodeCRD(&apiextensionsv1.CustomResourceDefinitionList{})
	assert.Error(t, err)
}

func TestCRDVersionArgs(t *testing.T) {
	crd, err := decodeCRD(loadMeasuredCRD(t))
	require.NoError(t, err)

	v1, err := crdVersionArgs("customresourcedefinition:gadgets.crd.mqlv.example.com", crd.Spec.Versions[0])
	require.NoError(t, err)
	assert.Equal(t, "customresourcedefinition:gadgets.crd.mqlv.example.com/v1", v1["__id"].Value)
	assert.Equal(t, true, v1["storage"].Value)
	assert.Equal(t, false, v1["deprecated"].Value)
	assert.Equal(t, "", v1["deprecationWarning"].Value)
	assert.Equal(t, []any{".spec.size"}, v1["selectableFields"].Value)
	assert.Len(t, v1["additionalPrinterColumns"].Value, 1)
	assert.Contains(t, v1["subresources"].Value, "status")
	assert.Equal(t, "object", v1["schema"].Value.(map[string]any)["type"])

	beta, err := crdVersionArgs("customresourcedefinition:gadgets.crd.mqlv.example.com", crd.Spec.Versions[1])
	require.NoError(t, err)
	assert.Equal(t, true, beta["deprecated"].Value)
	assert.Equal(t, "crd.mqlv.example.com/v1beta1 Gadget is deprecated; use v1", beta["deprecationWarning"].Value)
	assert.Nil(t, beta["subresources"].Value)

	// Synthetic: a version without a schema reads null, not an empty dict.
	bare, err := crdVersionArgs("x", apiextensionsv1.CustomResourceDefinitionVersion{Name: "v2"})
	require.NoError(t, err)
	assert.Nil(t, bare["schema"].Value)
}

func TestCRDConversionService(t *testing.T) {
	crd, err := decodeCRD(loadMeasuredCRD(t))
	require.NoError(t, err)
	svc := crdConversionService(crd)
	require.NotNil(t, svc)
	assert.Equal(t, "mqlv-crd", svc.Namespace)
	assert.Equal(t, "convert", svc.Name)

	// Synthetic: no conversion block, the default None strategy.
	assert.Nil(t, crdConversionService(&apiextensionsv1.CustomResourceDefinition{}))

	// Synthetic: a webhook configured by URL has no service.
	url := "https://convert.example.com/convert"
	byURL := &apiextensionsv1.CustomResourceDefinition{Spec: apiextensionsv1.CustomResourceDefinitionSpec{
		Conversion: &apiextensionsv1.CustomResourceConversion{
			Strategy: apiextensionsv1.WebhookConverter,
			Webhook:  &apiextensionsv1.WebhookConversion{ClientConfig: &apiextensionsv1.WebhookClientConfig{URL: &url}},
		},
	}}
	assert.Nil(t, crdConversionService(byURL))

	// Synthetic: a None strategy with a leftover webhook block does not call it.
	none := crd.DeepCopy()
	none.Spec.Conversion.Strategy = apiextensionsv1.NoneConverter
	assert.Nil(t, crdConversionService(none))
}

func testCustomResource(apiVersion, kind, name string) *mqlK8sCustomresource {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion(apiVersion)
	u.SetKind(kind)
	u.SetName(name)
	cr := &mqlK8sCustomresource{}
	cr.obj = u
	return cr
}

func TestCRDInstances(t *testing.T) {
	// Synthetic: two definitions share a kind name in different groups; only
	// the group of the definition asked about matches.
	a := testCustomResource("a.example.com/v1", "Widget", "w1")
	b := testCustomResource("b.example.com/v1", "Widget", "w1")
	other := testCustomResource("a.example.com/v1", "Gizmo", "g1")
	notMeta := &mqlK8sCustomresource{}
	notMeta.obj = &metav1.ObjectMeta{Name: "x"}

	got := crdInstances([]any{a, b, other, notMeta}, "a.example.com", "Widget")
	require.Len(t, got, 1)
	assert.Same(t, a, got[0])

	assert.Empty(t, crdInstances([]any{a, b}, "c.example.com", "Widget"))

	// Measured: a manifest scan of a definition plus one of its objects lists
	// the object twice in k8s.customresources (mql 14.4.0, 2026-12-03).
	got = crdInstances([]any{a, a}, "a.example.com", "Widget")
	assert.Len(t, got, 1)
}

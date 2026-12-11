// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Kubernetes requires label/annotation values to be strings, but YAML
// unmarshaling can hand us ints, bools, or nil when a manifest is
// non-compliant. coerceStringMap preserves every value as a string
// rather than silently dropping the non-string ones.
func TestCoerceStringMap(t *testing.T) {
	in := map[string]any{
		"app":      "demo",
		"replicas": 3,                // int from `replicas: 3`
		"enabled":  true,             // bool
		"none":     nil,              // nil
		"f":        3.14,             // float
		"nested":   map[string]int{}, // arbitrary, stringified
	}
	got := coerceStringMap(in)

	assert.Equal(t, "demo", got["app"])
	assert.Equal(t, "3", got["replicas"], "ints survive as decimal strings")
	assert.Equal(t, "true", got["enabled"], "bools survive as 'true'/'false'")
	assert.Equal(t, "", got["none"], "nil becomes empty string")
	assert.Equal(t, "3.14", got["f"])
	assert.Contains(t, got["nested"], "map", "fallback %v rendering for unknowns")
	assert.Len(t, got, len(in), "no entries dropped")
}

func TestCoerceStringMap_EmptyInputReturnsNonNil(t *testing.T) {
	got := coerceStringMap(nil)
	assert.NotNil(t, got, "downstream MapData expects a non-nil map")
	assert.Len(t, got, 0)
}

func TestCoerceStringMap_EmptyMap(t *testing.T) {
	got := coerceStringMap(map[string]any{})
	assert.NotNil(t, got)
	assert.Len(t, got, 0)
}

func TestClassifyPatch_StrategicMerge(t *testing.T) {
	// A mapping with apiVersion/kind is a strategic-merge patch.
	raw := []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: myapp
spec:
  replicas: 3
`)
	format, ops := classifyPatch(raw, hintNone)
	assert.Equal(t, patchFormatStrategicMerge, format)
	assert.Empty(t, ops, "strategic-merge patches carry no decomposed operations")
}

func TestClassifyPatch_JSON6902(t *testing.T) {
	// A sequence whose elements each carry an `op` key is JSON6902.
	raw := []byte(`- op: add
  path: /spec/template/spec/containers/0/env
  value:
    - name: LOG_LEVEL
      value: debug
- op: remove
  path: /spec/template/spec/containers/0/securityContext
`)
	format, ops := classifyPatch(raw, hintNone)
	assert.Equal(t, patchFormatJSON6902, format)
	assert.Len(t, ops, 2)

	assert.Equal(t, "add", ops[0].op)
	assert.Equal(t, "/spec/template/spec/containers/0/env", ops[0].path)
	assert.True(t, ops[0].hasValue, "add carries a value")
	assert.NotNil(t, ops[0].value)

	assert.Equal(t, "remove", ops[1].op)
	assert.Equal(t, "/spec/template/spec/containers/0/securityContext", ops[1].path)
	assert.False(t, ops[1].hasValue, "remove carries no value")
}

func TestClassifyPatch_JSON6902InlineArray(t *testing.T) {
	// JSON array syntax is equally valid and classifies the same way.
	raw := []byte(`[{"op":"replace","path":"/spec/replicas","value":5}]`)
	format, ops := classifyPatch(raw, hintNone)
	assert.Equal(t, patchFormatJSON6902, format)
	assert.Len(t, ops, 1)
	assert.Equal(t, "replace", ops[0].op)
	assert.Equal(t, "/spec/replicas", ops[0].path)
	assert.True(t, ops[0].hasValue)
	assert.EqualValues(t, 5, ops[0].value)
}

func TestClassifyPatch_SequenceWithoutOpIsStrategicMerge(t *testing.T) {
	// A sequence whose elements lack `op` is not a JSON6902 patch.
	raw := []byte(`- name: a
  value: 1
`)
	format, ops := classifyPatch(raw, hintNone)
	assert.Equal(t, patchFormatStrategicMerge, format)
	assert.Empty(t, ops)
}

func TestClassifyPatch_Hints(t *testing.T) {
	// A forced strategic-merge hint never decomposes operations even if the
	// content looks like JSON6902.
	json6902 := []byte(`- op: remove
  path: /spec
`)
	format, ops := classifyPatch(json6902, hintStrategicMerge)
	assert.Equal(t, patchFormatStrategicMerge, format)
	assert.Empty(t, ops)

	// A forced json6902 hint decodes whatever operations are present.
	format, ops = classifyPatch(json6902, hintJSON6902)
	assert.Equal(t, patchFormatJSON6902, format)
	assert.Len(t, ops, 1)
	assert.Equal(t, "remove", ops[0].op)
}

func TestClassifyPatch_MalformedIsStrategicMerge(t *testing.T) {
	// Malformed YAML must never panic and falls back to strategic-merge.
	format, ops := classifyPatch([]byte("this: : : not valid"), hintNone)
	assert.Equal(t, patchFormatStrategicMerge, format)
	assert.Empty(t, ops)

	// Empty content is strategic-merge with no operations.
	format, ops = classifyPatch(nil, hintNone)
	assert.Equal(t, patchFormatStrategicMerge, format)
	assert.Empty(t, ops)
}

// Measured: helm v4.3.3 on macOS, 2026-12-10, rendered through kustomize api
// v0.21.3. The vendored chart under testdata/helm-chart/charts/demo is
// inflated with the kustomization's valuesInline and namespace.
func TestRenderKustomization_InflatesHelmCharts(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	before := listFiles(t, "../testdata/helm-chart")
	rendered, err := renderKustomization("../testdata/helm-chart", helm)
	require.NoError(t, err)
	require.Len(t, rendered, 2)
	assert.Equal(t, before, listFiles(t, "../testdata/helm-chart"), "nothing may be written into the scanned tree")

	byKind := map[string]map[string]any{}
	for _, obj := range rendered {
		byKind[obj["kind"].(string)] = obj
	}
	deploy := byKind["Deployment"]
	require.NotNil(t, deploy)
	meta := deploy["metadata"].(map[string]any)
	assert.Equal(t, "web-demo", meta["name"])
	assert.Equal(t, "demo", meta["namespace"], "the kustomization namespace reaches the chart as .Release.Namespace")
	assert.EqualValues(t, 2, deploy["spec"].(map[string]any)["replicas"], "valuesInline overrides the chart default of 1")

	// Kustomize's namespace transformer skips chart output, so an object whose
	// template sets no namespace stays without one, as with kustomize build.
	svc := byKind["Service"]
	require.NotNil(t, svc)
	assert.Nil(t, svc["metadata"].(map[string]any)["namespace"])
}

// Synthetic: no helm binary at the configured path. The render must fail with
// an error naming helm, never succeed with an empty resource list.
func TestRenderKustomization_HelmChartsWithoutHelmBinary(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "helm")
	rendered, err := renderKustomization("../testdata/helm-chart", missing)
	require.Error(t, err)
	assert.Nil(t, rendered)
	assert.Contains(t, err.Error(), "cannot inflate helmCharts")
	assert.Contains(t, err.Error(), missing)
}

// Synthetic: a bare command name that PATH doesn't resolve, which is what
// helmCommand returns when there is no helm on PATH.
func TestRenderKustomization_HelmChartsWithHelmNotOnPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cmd := helmCommand()
	assert.Equal(t, "helm", cmd)
	_, err := renderKustomization("../testdata/helm-chart", cmd)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot inflate helmCharts")
}

// Synthetic: a kustomization without helmCharts must render whether or not
// helm is available.
func TestRenderKustomization_NoHelmChartsNeedsNoHelm(t *testing.T) {
	rendered, err := renderKustomization("../testdata/basic", filepath.Join(t.TempDir(), "helm"))
	require.NoError(t, err)
	assert.Len(t, rendered, 4, "deployment, service, generated configmap and secret")
}

// Synthetic: a render failure that has nothing to do with helm keeps its own
// error instead of being reported as a missing helm binary.
func TestRenderKustomization_OtherFailuresAreNotBlamedOnHelm(t *testing.T) {
	_, err := renderKustomization("../testdata/broken-render", filepath.Join(t.TempDir(), "helm"))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "cannot inflate helmCharts")
	assert.Contains(t, err.Error(), "nonexistent.yaml")
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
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

// workloadsImages is the image list `kubectl kustomize testdata/workloads`
// renders. Measured: kubectl v1.36.1 (kustomize v5.8.1), macOS, 2026-12-10.
// The Deployment's two nginx containers share one image, and the Pod's
// busybox image repeats the Deployment's, so each appears once.
var workloadsImages = []string{
	"nginx:1.27.3",
	"registry.example.com/mirror/busybox:1.36",
	"ghcr.io/example/migrate:v2",
	"ghcr.io/example/report@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
	"docker.io/library/alpine:3.20",
}

func TestPodImages(t *testing.T) {
	container := func(image any) map[string]any { return map[string]any{"name": "c", "image": image} }
	podSpec := func(lists map[string][]any) map[string]any {
		spec := map[string]any{}
		for k, v := range lists {
			spec[k] = v
		}
		return spec
	}
	tmpl := func(spec map[string]any) map[string]any {
		return map[string]any{"template": map[string]any{"spec": spec}}
	}

	tests := []struct {
		name string
		obj  map[string]any
		want []string
	}{
		{
			// Synthetic: containers, then init containers, then ephemeral
			// containers, each image once.
			name: "pod with every container list",
			obj: map[string]any{"kind": "Pod", "spec": podSpec(map[string][]any{
				"containers":          {container("app:1"), container("sidecar:2"), container("app:1")},
				"initContainers":      {container("init:3")},
				"ephemeralContainers": {container("debug:4")},
			})},
			want: []string{"app:1", "sidecar:2", "init:3", "debug:4"},
		},
		{
			// Synthetic: every workload kind with a spec.template.
			name: "deployment",
			obj:  map[string]any{"kind": "Deployment", "spec": tmpl(podSpec(map[string][]any{"containers": {container("web:1")}}))},
			want: []string{"web:1"},
		},
		{
			name: "statefulset",
			obj:  map[string]any{"kind": "StatefulSet", "spec": tmpl(podSpec(map[string][]any{"containers": {container("db:1")}}))},
			want: []string{"db:1"},
		},
		{
			name: "daemonset",
			obj:  map[string]any{"kind": "DaemonSet", "spec": tmpl(podSpec(map[string][]any{"initContainers": {container("agent-init:1")}}))},
			want: []string{"agent-init:1"},
		},
		{
			name: "replicaset",
			obj:  map[string]any{"kind": "ReplicaSet", "spec": tmpl(podSpec(map[string][]any{"containers": {container("rs:1")}}))},
			want: []string{"rs:1"},
		},
		{
			name: "replicationcontroller",
			obj:  map[string]any{"kind": "ReplicationController", "spec": tmpl(podSpec(map[string][]any{"containers": {container("rc:1")}}))},
			want: []string{"rc:1"},
		},
		{
			name: "job",
			obj:  map[string]any{"kind": "Job", "spec": tmpl(podSpec(map[string][]any{"containers": {container("job:1")}}))},
			want: []string{"job:1"},
		},
		{
			// Synthetic: a CronJob nests the pod template one level deeper.
			name: "cronjob",
			obj: map[string]any{"kind": "CronJob", "spec": map[string]any{
				"jobTemplate": map[string]any{"spec": tmpl(podSpec(map[string][]any{"containers": {container("cron:1")}}))},
			}},
			want: []string{"cron:1"},
		},
		{
			// Synthetic: a PodTemplate has its template at the top level.
			name: "podtemplate",
			obj:  map[string]any{"kind": "PodTemplate", "template": map[string]any{"spec": podSpec(map[string][]any{"containers": {container("pt:1")}})}},
			want: []string{"pt:1"},
		},
		{
			// Synthetic: a CronJob's spec.template is not where its pods come
			// from, so an image placed there is not reported.
			name: "cronjob with a misplaced template",
			obj:  map[string]any{"kind": "CronJob", "spec": tmpl(podSpec(map[string][]any{"containers": {container("wrong:1")}}))},
			want: nil,
		},
		{
			// Synthetic: kinds without a pod spec have no images.
			name: "service",
			obj:  map[string]any{"kind": "Service", "spec": tmpl(podSpec(map[string][]any{"containers": {container("x:1")}}))},
			want: nil,
		},
		{
			// Synthetic: missing image, non-string image, non-map container and
			// a template that is not a mapping are skipped without a panic.
			name: "malformed containers",
			obj: map[string]any{"kind": "Pod", "spec": podSpec(map[string][]any{
				"containers": {map[string]any{"name": "noimage"}, container(42), container(""), "not-a-map", container("ok:1")},
			})},
			want: []string{"ok:1"},
		},
		{
			name: "template not a mapping",
			obj:  map[string]any{"kind": "Deployment", "spec": map[string]any{"template": "oops"}},
			want: nil,
		},
		{
			name: "no kind",
			obj:  map[string]any{"spec": podSpec(map[string][]any{"containers": {container("x:1")}})},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, podImages(tt.obj))
		})
	}
}

// Measured: see workloadsImages. The kustomization's images: overrides are
// applied before the images are read.
func TestRenderedImagesWorkloadsFixture(t *testing.T) {
	k := onlyKustomization(t, newPathTestRuntime(t, "../testdata/workloads"))
	images, err := k.renderedImages()
	require.NoError(t, err)
	assert.Equal(t, convert.SliceAnyToInterface(workloadsImages), images)

	resources, err := k.resources()
	require.NoError(t, err)
	byKind := map[string]*mqlKustomizeResource{}
	for _, r := range resources {
		res := r.(*mqlKustomizeResource)
		byKind[res.Kind.Data] = res
	}
	assert.Equal(t, []any{"nginx:1.27.3", "registry.example.com/mirror/busybox:1.36", "ghcr.io/example/migrate:v2"}, byKind["Deployment"].Images.Data)
	assert.Equal(t, []any{"registry.example.com/mirror/busybox:1.36", "docker.io/library/alpine:3.20"}, byKind["Pod"].Images.Data)
	assert.Empty(t, byKind["Service"].Images.Data)
	assert.Empty(t, byKind["ConfigMap"].Images.Data)
}

// Measured: `kubectl kustomize --enable-helm testdata/helm-chart` (kustomize
// v5.8.1, helm v4.3.3, 2026-12-10) renders the chart's Deployment with
// nginx:1.27.
func TestRenderedImagesHelmChartFixture(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not on PATH")
	}
	k := onlyKustomization(t, newPathTestRuntime(t, "../testdata/helm-chart"))
	images, err := k.renderedImages()
	require.NoError(t, err)
	assert.Equal(t, []any{"nginx:1.27"}, images)
}

// Synthetic: a failed build is an error, never an empty image list.
func TestRenderedImagesBuildFailure(t *testing.T) {
	k := onlyKustomization(t, newPathTestRuntime(t, "../testdata/broken-render"))
	images, err := k.renderedImages()
	require.Error(t, err)
	assert.Nil(t, images)
}

// Synthetic: a ConfigMap whose data has an unquoted integer key. krusty
// hands its output over as JSON-derived YAML, so the key reads as a string
// and the resource is created.
func TestRenderKustomization_IntegerMapKeys(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte("resources:\n  - cm.yaml\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cm.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: errors\ndata:\n  404: not found\n"), 0o600))

	rendered, err := renderKustomization(dir, filepath.Join(t.TempDir(), "helm"))
	require.NoError(t, err)
	require.Len(t, rendered, 1)
	assert.Equal(t, map[string]any{"404": "not found"}, rendered[0]["data"])

	res, err := newMqlKustomizeResource(newTestRuntime(), dir, 0, rendered[0])
	require.NoError(t, err)
	assert.Equal(t, "errors", res.Name.Data)
}

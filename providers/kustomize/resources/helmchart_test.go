// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: each helmCharts field decodes, and vendored follows krusty's
// chart-home layout under a custom helmGlobals.chartHome.
func TestKustomizationHelmCharts(t *testing.T) {
	rt, _ := newMultiFileTestRuntime(t, map[string]string{
		"kustomization.yaml": `helmGlobals:
  chartHome: third_party/charts
helmCharts:
  - name: ingress
    version: 4.11.3
    repo: https://charts.example.invalid
    releaseName: edge
    namespace: ingress-system
    valuesFile: values/ingress.yaml
    additionalValuesFiles:
      - values/prod.yaml
      - values/region.yaml
    includeCRDs: true
  - name: demo
  - name: missing
    version: 1.0.0
    repo: https://charts.example.invalid
  - name: ../escape
`,
		"third_party/charts/ingress-4.11.3/ingress/Chart.yaml": "name: ingress\nversion: 4.11.3\n",
		"third_party/charts/demo/Chart.yaml":                   "name: demo\nversion: 0.1.0\n",
		// A chart named like the escaping entry exists next to the
		// kustomization; it must still not count as vendored.
		"../escape/Chart.yaml": "name: escape\n",
	})
	k := onlyKustomization(t, rt)

	charts, err := k.helmCharts()
	require.NoError(t, err)
	require.Len(t, charts, 4)

	ingress := charts[0].(*mqlKustomizeHelmChart)
	assert.Equal(t, "ingress", ingress.Name.Data)
	assert.Equal(t, "4.11.3", ingress.Version.Data)
	assert.Equal(t, "https://charts.example.invalid", ingress.Repo.Data)
	assert.Equal(t, "edge", ingress.ReleaseName.Data)
	assert.Equal(t, "ingress-system", ingress.Namespace.Data)
	assert.Equal(t, "values/ingress.yaml", ingress.ValuesFile.Data)
	assert.Equal(t, []any{"values/prod.yaml", "values/region.yaml"}, ingress.AdditionalValuesFiles.Data)
	assert.True(t, ingress.IncludeCRDs.Data)
	assert.True(t, ingress.Vendored.Data, "repo and version: vendored under <chartHome>/<name>-<version>/<name>")

	demo := charts[1].(*mqlKustomizeHelmChart)
	assert.Equal(t, "", demo.Version.Data)
	assert.False(t, demo.IncludeCRDs.Data)
	assert.Empty(t, demo.AdditionalValuesFiles.Data)
	assert.True(t, demo.Vendored.Data, "no repo: vendored under <chartHome>/<name>")

	assert.False(t, charts[2].(*mqlKustomizeHelmChart).Vendored.Data, "a chart absent from the chart home is not vendored")
	assert.False(t, charts[3].(*mqlKustomizeHelmChart).Vendored.Data, "a name that is not a plain directory name is never vendored")
}

// Synthetic: the deprecated helmChartInflationGenerator field is converted
// into helmCharts and helmGlobals, as kustomize does.
func TestKustomizationHelmChartsFromInflationGenerator(t *testing.T) {
	rt, _ := newMultiFileTestRuntime(t, map[string]string{
		"kustomization.yaml": `helmChartInflationGenerator:
  - chartName: legacy
    chartVersion: 2.0.0
    chartRepoUrl: https://charts.example.invalid
    chartHome: vendor
    releaseName: old
`,
	})
	k := onlyKustomization(t, rt)

	assert.Equal(t, "vendor", k.HelmChartHome.Data)
	charts, err := k.helmCharts()
	require.NoError(t, err)
	require.Len(t, charts, 1)
	chart := charts[0].(*mqlKustomizeHelmChart)
	assert.Equal(t, "legacy", chart.Name.Data)
	assert.Equal(t, "2.0.0", chart.Version.Data)
	assert.Equal(t, "old", chart.ReleaseName.Data)
	assert.False(t, chart.Vendored.Data)
}

// Synthetic: a chart directory that is a symlink, or a chart home that leaves
// the kustomization directory, is not vendored even though the chart exists.
func TestKustomizationHelmChartsVendoredRefusesLinksAndEscapes(t *testing.T) {
	t.Run("symlinked chart directory", func(t *testing.T) {
		rt, dir := newMultiFileTestRuntime(t, map[string]string{
			"kustomization.yaml":   "helmCharts:\n  - name: demo\n",
			"real/demo/Chart.yaml": "name: demo\n",
			"charts/.keep":         "",
		})
		require.NoError(t, os.Symlink(filepath.Join(dir, "real", "demo"), filepath.Join(dir, "charts", "demo")))
		charts, err := onlyKustomization(t, rt).helmCharts()
		require.NoError(t, err)
		require.Len(t, charts, 1)
		assert.False(t, charts[0].(*mqlKustomizeHelmChart).Vendored.Data)
	})

	t.Run("chart home outside", func(t *testing.T) {
		rt, _ := newMultiFileTestRuntime(t, map[string]string{
			"kustomization.yaml":        "helmGlobals:\n  chartHome: ../shared\nhelmCharts:\n  - name: demo\n",
			"../shared/demo/Chart.yaml": "name: demo\n",
		})
		charts, err := onlyKustomization(t, rt).helmCharts()
		require.NoError(t, err)
		require.Len(t, charts, 1)
		assert.False(t, charts[0].(*mqlKustomizeHelmChart).Vendored.Data)
	})
}

// Measured: testdata/helm-chart, whose chart is vendored under charts/demo and
// renders with `kubectl kustomize --enable-helm` (kustomize v5.8.1, helm
// v4.3.3, 2026-12-10).
func TestKustomizationHelmChartsVendoredFixture(t *testing.T) {
	k := onlyKustomization(t, newPathTestRuntime(t, "../testdata/helm-chart"))
	charts, err := k.helmCharts()
	require.NoError(t, err)
	require.Len(t, charts, 1)
	chart := charts[0].(*mqlKustomizeHelmChart)
	assert.Equal(t, "demo", chart.Name.Data)
	assert.Equal(t, "web", chart.ReleaseName.Data)
	assert.True(t, chart.Vendored.Data)
	assert.Equal(t, "charts", k.HelmChartHome.Data)
}

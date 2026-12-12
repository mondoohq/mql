// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// copyDir copies the regular files and directories of src into dst.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	}))
}

// listFiles returns every path below dir, so a test can prove a render
// created nothing in the scanned tree.
func listFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	require.NoError(t, filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out = append(out, p)
		return nil
	}))
	return out
}

// helmFixture creates a kustomization directory holding the given
// kustomization.yaml and, when chartDir is set, a copy of the demo chart at
// that path relative to the directory.
func helmFixture(t *testing.T, kustomization, chartDir string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte(kustomization), 0o600))
	if chartDir != "" {
		copyDir(t, "../testdata/helm-chart/charts/demo", filepath.Join(dir, chartDir))
	}
	return dir
}

// renderWithoutHelm renders dir with a helm path that doesn't exist. An error
// about the missing helm binary would mean helm was about to be started; the
// guard must fail first.
func renderWithoutHelm(t *testing.T, dir string) error {
	t.Helper()
	before := listFiles(t, dir)
	rendered, err := renderKustomization(dir, filepath.Join(t.TempDir(), "helm"))
	require.Error(t, err)
	assert.Nil(t, rendered)
	assert.NotContains(t, err.Error(), "cannot inflate helmCharts", "helm must not be started")
	assert.Equal(t, before, listFiles(t, dir), "nothing may be written into the scanned tree")
	return err
}

// Synthetic: a chart with a repo that is not in the chart home would be
// fetched with `helm pull`. It fails without starting helm.
func TestRenderKustomization_ChartNotVendored(t *testing.T) {
	dir := helmFixture(t, `helmCharts:
  - name: demo
    repo: https://charts.example.invalid
    version: 0.1.0
`, "")
	err := renderWithoutHelm(t, dir)
	assert.Contains(t, err.Error(), `helm chart "demo" (0.1.0) is not vendored under`)
	assert.Contains(t, err.Error(), "charts are not downloaded during a scan")
}

// Synthetic: the check reaches a base, not only the kustomization rendered.
func TestRenderKustomization_ChartNotVendoredInBase(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "base"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "overlay"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(root, "base", "kustomization.yaml"), []byte(`helmCharts:
  - name: demo
    repo: https://charts.example.invalid
    version: 0.1.0
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "overlay", "kustomization.yaml"), []byte(`resources:
  - ../base
`), 0o600))
	err := renderWithoutHelm(t, filepath.Join(root, "overlay"))
	assert.Contains(t, err.Error(), "is not vendored under")
}

// Measured: helm v4.3.3 on macOS, 2026-12-10, kustomize api v0.21.3. A chart
// with a repo and version that is vendored under krusty's
// <chartHome>/<name>-<version>/<name> layout renders from the vendored copy;
// the repo host doesn't resolve, so a pull would have failed the render.
func TestRenderKustomization_VendoredChartWithRepoIsNotPulled(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	dir := helmFixture(t, `helmCharts:
  - name: demo
    releaseName: web
    repo: https://charts.example.invalid
    version: 0.1.0
`, "charts/demo-0.1.0/demo")
	before := listFiles(t, dir)
	rendered, err := renderKustomization(dir, helm)
	require.NoError(t, err)
	assert.Len(t, rendered, 2)
	assert.Equal(t, before, listFiles(t, dir), "nothing may be written into the scanned tree")
}

// Synthetic: chart names, chart homes, values files and symlinks that leave
// the kustomization directory are refused before helm starts.
func TestRenderKustomization_ChartPathsMustStayInside(t *testing.T) {
	t.Run("name with ..", func(t *testing.T) {
		dir := helmFixture(t, "helmCharts:\n  - name: ../demo\n", "charts/demo")
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "is not a plain directory name")
	})
	t.Run("version with a separator", func(t *testing.T) {
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n    repo: https://charts.example.invalid\n    version: ../../x\n", "charts/demo")
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "is not a plain directory name")
	})
	t.Run("chart home above the directory", func(t *testing.T) {
		dir := helmFixture(t, "helmGlobals:\n  chartHome: ../../\nhelmCharts:\n  - name: demo\n", "charts/demo")
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "helm chart home ../../ resolves outside")
	})
	t.Run("absolute chart home", func(t *testing.T) {
		outside := t.TempDir()
		copyDir(t, "../testdata/helm-chart/charts/demo", filepath.Join(outside, "demo"))
		dir := helmFixture(t, "helmGlobals:\n  chartHome: "+outside+"\nhelmCharts:\n  - name: demo\n", "")
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "resolves outside")
	})
	t.Run("chart directory is a symlink out", func(t *testing.T) {
		outside := t.TempDir()
		copyDir(t, "../testdata/helm-chart/charts/demo", filepath.Join(outside, "demo"))
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n", "")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts"), 0o750))
		require.NoError(t, os.Symlink(filepath.Join(outside, "demo"), filepath.Join(dir, "charts", "demo")))
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), `helm chart "demo" contains a symlink (charts/demo); symlinks are not followed during a scan`)
	})
	t.Run("chart home is a symlink to a directory inside", func(t *testing.T) {
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n", "vendor/demo")
		require.NoError(t, os.Symlink(filepath.Join(dir, "vendor"), filepath.Join(dir, "charts")))
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "contains a symlink (charts)")
	})
	t.Run("symlink inside the chart points out", func(t *testing.T) {
		outside := t.TempDir()
		secret := filepath.Join(outside, "secret.txt")
		require.NoError(t, os.WriteFile(secret, []byte("s3cret"), 0o600))
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n", "charts/demo")
		require.NoError(t, os.Symlink(secret, filepath.Join(dir, "charts", "demo", "secret.txt")))
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "contains a symlink (charts/demo/secret.txt)")
	})
	t.Run("symlink to a contained directory whose contents link out", func(t *testing.T) {
		// WalkDir does not descend into a symlinked directory, so checking only
		// where each link points would accept docs -> ../../shared and never
		// see shared/leak.txt -> outside.
		outside := t.TempDir()
		secret := filepath.Join(outside, "secret.txt")
		require.NoError(t, os.WriteFile(secret, []byte("s3cret"), 0o600))
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n", "charts/demo")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "shared"), 0o750))
		require.NoError(t, os.Symlink(secret, filepath.Join(dir, "shared", "leak.txt")))
		require.NoError(t, os.Symlink(filepath.Join(dir, "shared"), filepath.Join(dir, "charts", "demo", "templates", "docs")))
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "contains a symlink (charts/demo/templates/docs)")
	})
	t.Run("symlink that stays inside the chart", func(t *testing.T) {
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n", "charts/demo")
		require.NoError(t, os.Symlink("values.yaml", filepath.Join(dir, "charts", "demo", "values-copy.yaml")))
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "contains a symlink (charts/demo/values-copy.yaml)")
	})
	t.Run("remote values file", func(t *testing.T) {
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n    valuesFile: https://example.invalid/values.yaml\n", "charts/demo")
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "must be a path inside the kustomization directory")
	})
	t.Run("additional values file above the directory", func(t *testing.T) {
		dir := helmFixture(t, "helmCharts:\n  - name: demo\n    additionalValuesFiles:\n      - ../values.yaml\n", "charts/demo")
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "helm values file ../values.yaml resolves outside")
	})
	t.Run("config home", func(t *testing.T) {
		dir := helmFixture(t, "helmGlobals:\n  configHome: /tmp/helm\nhelmCharts:\n  - name: demo\n", "charts/demo")
		err := renderWithoutHelm(t, dir)
		assert.Contains(t, err.Error(), "helmGlobals.configHome")
	})
}

// Synthetic: helm settings point into a temporary directory during the render
// and are restored afterwards, both a variable that was set and one that
// wasn't.
func TestWithHelmEnv(t *testing.T) {
	t.Setenv("HELM_PLUGINS", "/operator/plugins")
	require.NoError(t, os.Unsetenv("HELM_REGISTRY_CONFIG"))

	var pluginsDir string
	require.NoError(t, withHelmEnv(func() error {
		pluginsDir = os.Getenv("HELM_PLUGINS")
		assert.NotEqual(t, "/operator/plugins", pluginsDir)
		fi, err := os.Stat(pluginsDir)
		require.NoError(t, err)
		assert.True(t, fi.IsDir())
		entries, err := os.ReadDir(pluginsDir)
		require.NoError(t, err)
		assert.Empty(t, entries, "no helm plugins are available")
		for _, k := range []string{"HELM_REPOSITORY_CONFIG", "HELM_REPOSITORY_CACHE", "HELM_REGISTRY_CONFIG", "HELM_CONFIG_HOME", "HELM_CACHE_HOME", "HELM_DATA_HOME"} {
			assert.Equal(t, filepath.Dir(pluginsDir), filepath.Dir(os.Getenv(k)), k)
		}
		return nil
	}))

	assert.Equal(t, "/operator/plugins", os.Getenv("HELM_PLUGINS"))
	_, set := os.LookupEnv("HELM_REGISTRY_CONFIG")
	assert.False(t, set)
	_, err := os.Stat(pluginsDir)
	assert.True(t, os.IsNotExist(err), "the temporary directory is removed")
}

// helmGeneratorConfigYAML is a HelmChartInflationGenerator config for the demo
// chart from a repo that doesn't resolve, so a `helm pull` would fail.
const helmGeneratorConfigYAML = `apiVersion: builtin
kind: HelmChartInflationGenerator
metadata:
  name: demo
name: demo
releaseName: web
repo: https://charts.example.invalid
version: 0.1.0
`

// Synthetic: a HelmChartInflationGenerator listed inline in generators names
// a chart that is not vendored. It fails without starting helm, and no chart
// home is created.
func TestRenderKustomization_InlineHelmGeneratorNotVendored(t *testing.T) {
	kust := "generators:\n  - |\n" + indent(helmGeneratorConfigYAML, "    ")
	dir := helmFixture(t, kust, "")
	err := renderWithoutHelm(t, dir)
	assert.Contains(t, err.Error(), `helm chart "demo" (0.1.0) is not vendored under`)
	assert.NoDirExists(t, filepath.Join(dir, "charts"))
}

// Synthetic: the same generator in a file listed in generators is checked
// against the listing kustomization's directory.
func TestRenderKustomization_HelmGeneratorFileNotVendored(t *testing.T) {
	dir := helmFixture(t, "generators:\n  - helm.yaml\n", "")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helm.yaml"), []byte(helmGeneratorConfigYAML), 0o600))
	err := renderWithoutHelm(t, dir)
	assert.Contains(t, err.Error(), `helm chart "demo" (0.1.0) is not vendored under`)
	assert.NoDirExists(t, filepath.Join(dir, "charts"))
}

// Synthetic: a generator file with an absolute chart home outside the
// kustomization directory is refused.
func TestRenderKustomization_HelmGeneratorChartHomeOutside(t *testing.T) {
	outside := t.TempDir()
	dir := helmFixture(t, "generators:\n  - helm.yaml\n", "")
	cfg := helmGeneratorConfigYAML + "chartHome: " + outside + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helm.yaml"), []byte(cfg), 0o600))
	err := renderWithoutHelm(t, dir)
	assert.Contains(t, err.Error(), "resolves outside the kustomization directory")
	assert.Empty(t, listFiles(t, outside)[1:], "nothing may be written into the chart home")
}

// Synthetic: a generator directory whose kustomization lists the generator
// config as a resource hands it to the outer kustomization's plugin loader.
// Its root is not known when the file is read, so the read fails.
func TestRenderKustomization_HelmGeneratorThroughDirectory(t *testing.T) {
	dir := helmFixture(t, "generators:\n  - gens\n", "")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "gens"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "gens", "kustomization.yaml"), []byte("resources:\n  - helm.yaml\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "gens", "helm.yaml"), []byte(helmGeneratorConfigYAML), 0o600))
	err := renderWithoutHelm(t, dir)
	assert.Contains(t, err.Error(), "holds a HelmChartInflationGenerator that is not listed by path")
	assert.NoDirExists(t, filepath.Join(dir, "charts"))
	assert.NoDirExists(t, filepath.Join(dir, "gens", "charts"))
}

// Synthetic: an inline generator whose chart is vendored under krusty's
// <chartHome>/<name>-<version>/<name> layout renders from the vendored copy.
func TestRenderKustomization_InlineHelmGeneratorVendored(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	kust := "generators:\n  - |\n" + indent(helmGeneratorConfigYAML, "    ")
	dir := helmFixture(t, kust, "charts/demo-0.1.0/demo")
	before := listFiles(t, dir)
	rendered, err := renderKustomization(dir, helm)
	require.NoError(t, err)
	assert.Len(t, rendered, 2)
	assert.Equal(t, before, listFiles(t, dir), "nothing may be written into the scanned tree")
}

// indent prefixes every non-empty line of s with prefix.
func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = prefix + l
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

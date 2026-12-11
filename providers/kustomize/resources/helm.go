// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"sigs.k8s.io/kustomize/api/konfig"
	kustomizeTypes "sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

// chartGuardFS checks every kustomization file krusty reads, before krusty
// acts on it, so the checks reach bases and components as well as the
// kustomization being rendered. A kustomization whose helmCharts would make
// krusty download a chart, or read or run anything outside the
// kustomization directory, fails the read, and with it the render, before
// helm is started.
type chartGuardFS struct {
	filesys.FileSystem
	mu  sync.Mutex
	err error
}

func (g *chartGuardFS) ReadFile(path string) ([]byte, error) {
	data, err := g.FileSystem.ReadFile(path)
	if err != nil || !slices.Contains(konfig.RecognizedKustomizationFileNames(), filepath.Base(path)) {
		return data, err
	}
	k := &kustomizeTypes.Kustomization{}
	if err := k.Unmarshal(data); err != nil {
		// Not ours to report: krusty parses the same bytes and fails with
		// its own error.
		return data, nil
	}
	k.FixKustomization()
	if err := checkHelmCharts(filepath.Dir(path), k); err != nil {
		g.mu.Lock()
		if g.err == nil {
			g.err = err
		}
		g.mu.Unlock()
		return nil, err
	}
	return data, nil
}

func (g *chartGuardFS) firstErr() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.err
}

// checkHelmCharts verifies that krusty can inflate every chart of the
// kustomization in root from local files alone. It mirrors how krusty's
// HelmChartInflationGenerator resolves a chart: the chart home is
// helmGlobals.chartHome (default "charts") relative to root, a chart with
// both a repo and a version lives under <chartHome>/<name>-<version>/<name>,
// any other under <chartHome>/<name>, and krusty runs `helm pull` only when
// that directory is missing. Everything helm reads must stay inside root, and
// the chart path holds no symlinks.
func checkHelmCharts(root string, k *kustomizeTypes.Kustomization) error {
	if len(k.HelmCharts) == 0 {
		return nil
	}
	if k.HelmGlobals != nil && k.HelmGlobals.ConfigHome != "" {
		return fmt.Errorf("kustomize: helmGlobals.configHome %q is not supported during a scan; "+
			"helm runs with a temporary configuration", k.HelmGlobals.ConfigHome)
	}
	chartHome := helmChartHome(k)
	absChartHome := absHelmChartHome(root, chartHome)
	if err := requireContained(root, absChartHome, "helm chart home "+chartHome); err != nil {
		return err
	}

	for _, chart := range k.HelmCharts {
		chartDir, err := helmChartDir(absChartHome, chart)
		if err != nil {
			return err
		}
		home := filepath.Dir(chartDir)
		if fi, err := os.Stat(chartDir); err != nil || !fi.IsDir() {
			return fmt.Errorf("kustomize: helm chart %q (%s) is not vendored under %s; "+
				"charts are not downloaded during a scan", chart.Name, chart.Version, home)
		}
		if err := requireNoSymlinks(root, chartDir, chart.Name); err != nil {
			return err
		}
		if err := requireContained(root, chartDir, "helm chart "+chart.Name); err != nil {
			return err
		}
		valuesFiles := chart.AdditionalValuesFiles
		if chart.ValuesFile != "" {
			valuesFiles = append([]string{chart.ValuesFile}, valuesFiles...)
		}
		for _, vf := range valuesFiles {
			if strings.Contains(vf, "://") || filepath.IsAbs(vf) {
				return fmt.Errorf("kustomize: helm values file %q of chart %q must be a path inside the kustomization directory", vf, chart.Name)
			}
			if err := requireContained(root, filepath.Join(root, vf), "helm values file "+vf); err != nil {
				return err
			}
		}
	}
	return nil
}

// helmChartHome returns the chart home of k as written: helmGlobals.chartHome,
// or krusty's default "charts" when it is unset.
func helmChartHome(k *kustomizeTypes.Kustomization) string {
	if k.HelmGlobals != nil && k.HelmGlobals.ChartHome != "" {
		return k.HelmGlobals.ChartHome
	}
	return kustomizeTypes.HelmDefaultHome
}

// absHelmChartHome resolves chartHome against the kustomization directory
// root, the way krusty does.
func absHelmChartHome(root, chartHome string) string {
	if filepath.IsAbs(chartHome) {
		return chartHome
	}
	return filepath.Join(root, chartHome)
}

// helmChartDir returns the directory krusty inflates chart from: a chart with
// both a repo and a version lives under <chartHome>/<name>-<version>/<name>,
// any other under <chartHome>/<name>. Names and versions that are not a single
// path element are refused, so the result always stays below absChartHome.
func helmChartDir(absChartHome string, chart kustomizeTypes.HelmChart) (string, error) {
	if !isPlainName(chart.Name) {
		return "", fmt.Errorf("kustomize: helm chart name %q is not a plain directory name", chart.Name)
	}
	home := absChartHome
	if chart.Version != "" && chart.Repo != "" {
		if !isPlainName(chart.Version) {
			return "", fmt.Errorf("kustomize: helm chart %q version %q is not a plain directory name", chart.Name, chart.Version)
		}
		home = filepath.Join(absChartHome, chart.Name+"-"+chart.Version)
	}
	return filepath.Join(home, chart.Name), nil
}

// isHelmChartVendored reports whether chart is present in the chart home of
// the kustomization in root, so krusty would inflate it without a download.
// It only looks at the file system: the chart home must stay inside root and
// the chart directory must be a real directory, not a symlink.
func isHelmChartVendored(root string, k *kustomizeTypes.Kustomization, chart kustomizeTypes.HelmChart) bool {
	chartHome := helmChartHome(k)
	absChartHome := absHelmChartHome(root, chartHome)
	if requireContained(root, absChartHome, "helm chart home "+chartHome) != nil {
		return false
	}
	chartDir, err := helmChartDir(absChartHome, chart)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(chartDir)
	return err == nil && fi.IsDir()
}

// isPlainName reports whether s can be used as a single path element.
func isPlainName(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}

// requireContained fails unless target, after resolving symlinks, lies inside
// root. A target that doesn't exist is checked lexically.
func requireContained(root, target, what string) error {
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		base = filepath.Clean(root)
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("kustomize: cannot resolve %s: %w", what, err)
		}
		// Resolve the part that exists so a symlinked parent still counts.
		resolved = filepath.Clean(target)
		if rb, err := filepath.EvalSymlinks(filepath.Dir(target)); err == nil {
			resolved = filepath.Join(rb, filepath.Base(target))
		}
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("kustomize: %s resolves outside the kustomization directory %s", what, root)
	}
	return nil
}

// requireNoSymlinks fails when the chart directory, any directory between
// root and it (the chart home included), or anything inside the chart is a
// symlink. helm follows symlinks while loading a chart, and a link that stays
// inside root can lead to a directory whose own links point elsewhere, so no
// symlink is followed at all. Charts unpacked by `helm pull` contain none.
func requireNoSymlinks(root, chartDir, name string) error {
	symlinkErr := func(p string) error {
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		return fmt.Errorf("kustomize: helm chart %q contains a symlink (%s); symlinks are not followed during a scan", name, filepath.ToSlash(rel))
	}

	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(chartDir))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("kustomize: helm chart %s resolves outside the kustomization directory %s", name, root)
	}
	cur := filepath.Clean(root)
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return symlinkErr(cur)
		}
	}

	return filepath.WalkDir(chartDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return symlinkErr(p)
		}
		return nil
	})
}

// helmEnvMu serializes renders while the process environment carries the
// helm settings below.
var helmEnvMu sync.Mutex

// withHelmEnv runs fn with every helm setting that could reach outside a
// temporary directory pointed into one, and restores the environment
// afterwards. krusty starts helm with the process environment plus
// HELM_CONFIG_HOME, HELM_CACHE_HOME and HELM_DATA_HOME, and has no option
// for any other variable, so the process environment is the only place to
// set the rest. Only helm reads these variables, and this provider starts
// helm nowhere else.
func withHelmEnv(fn func() error) error {
	tmp, err := os.MkdirTemp("", "mql-kustomize-helm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	pins := map[string]string{
		"HELM_PLUGINS":           filepath.Join(tmp, "plugins"),
		"HELM_REPOSITORY_CONFIG": filepath.Join(tmp, "repositories.yaml"),
		"HELM_REPOSITORY_CACHE":  filepath.Join(tmp, "repository"),
		"HELM_REGISTRY_CONFIG":   filepath.Join(tmp, "registry.json"),
		"HELM_CONFIG_HOME":       filepath.Join(tmp, "config"),
		"HELM_CACHE_HOME":        filepath.Join(tmp, "cache"),
		"HELM_DATA_HOME":         filepath.Join(tmp, "data"),
	}
	if err := os.Mkdir(pins["HELM_PLUGINS"], 0o700); err != nil {
		return err
	}

	helmEnvMu.Lock()
	defer helmEnvMu.Unlock()
	type prev struct {
		val string
		set bool
	}
	saved := make(map[string]prev, len(pins))
	defer func() {
		for k, p := range saved {
			if p.set {
				_ = os.Setenv(k, p.val)
			} else {
				_ = os.Unsetenv(k)
			}
		}
	}()
	for k, v := range pins {
		old, ok := os.LookupEnv(k)
		saved[k] = prev{old, ok}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return fn()
}

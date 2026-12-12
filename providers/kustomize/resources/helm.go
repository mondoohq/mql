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
	"sigs.k8s.io/kustomize/api/provider"
	"sigs.k8s.io/kustomize/api/resmap"
	kustomizeTypes "sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
	sigsyaml "sigs.k8s.io/yaml"
)

// chartGuardFS checks every kustomization file krusty reads, before krusty
// acts on it, so the checks reach bases and components as well as the
// kustomization being rendered. A kustomization fails the read, and with it
// the render, before helm is started or anything is fetched, when:
//
//   - it references a remote resource, base, component or file, which krusty
//     would clone or download;
//   - its helmCharts, or a HelmChartInflationGenerator plugin config it lists,
//     would make krusty download a chart, or read or run anything outside the
//     kustomization directory.
//
// A plugin config is checked against the kustomization that lists it in
// generators, transformers or validators, inline or as a file, since that
// kustomization's directory is the plugin's root. A directory entry there is
// refused: krusty builds it and loads whatever comes out as plugin configs,
// so no file in it can be checked in advance. A file holding a
// HelmChartInflationGenerator config that no kustomization listed by path
// also fails its read.
type chartGuardFS struct {
	filesys.FileSystem
	mu        sync.Mutex
	err       error
	validated map[string]struct{}
}

// helmGeneratorKind is the kind of krusty's builtin helm plugin.
const helmGeneratorKind = "HelmChartInflationGenerator"

// helmGeneratorConfig is the configuration of krusty's
// HelmChartInflationGenerator plugin, which embeds both types the same way.
type helmGeneratorConfig struct {
	kustomizeTypes.HelmGlobals
	kustomizeTypes.HelmChart
}

func (g *chartGuardFS) ReadFile(path string) ([]byte, error) {
	data, err := g.FileSystem.ReadFile(path)
	if err != nil {
		return data, err
	}
	if !slices.Contains(konfig.RecognizedKustomizationFileNames(), filepath.Base(path)) {
		if err := g.checkPluginFile(path, data); err != nil {
			return nil, g.fail(err)
		}
		return data, nil
	}
	k := &kustomizeTypes.Kustomization{}
	if err := k.Unmarshal(data); err != nil {
		// Not ours to report: krusty parses the same bytes and fails with
		// its own error.
		return data, nil
	}
	k.FixKustomization()
	dir := filepath.Dir(path)
	if err := checkRemoteReferences(dir, k); err != nil {
		return nil, g.fail(err)
	}
	if err := checkHelmCharts(dir, k); err != nil {
		return nil, g.fail(err)
	}
	if err := g.checkPluginEntries(dir, k); err != nil {
		return nil, g.fail(err)
	}
	return data, nil
}

// fail records the first error of the render and returns err.
func (g *chartGuardFS) fail(err error) error {
	g.mu.Lock()
	if g.err == nil {
		g.err = err
	}
	g.mu.Unlock()
	return err
}

func (g *chartGuardFS) firstErr() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.err
}

// newResMapFactory returns the resource map factory krusty parses plugin
// configs with.
func newResMapFactory() *resmap.Factory {
	return resmap.NewFactory(provider.NewDepProvider().GetResourceFactory())
}

// checkPluginEntries checks every HelmChartInflationGenerator config that the
// kustomization in dir lists in generators, transformers or validators. krusty
// reads an entry as inline plugin configs when it parses as resources, and as
// a path otherwise. A file is read and checked here, and recorded so the
// later read by krusty passes. Remote and directory entries are refused; a
// path that doesn't exist is left to krusty, which fails on it.
func (g *chartGuardFS) checkPluginEntries(dir string, k *kustomizeTypes.Kustomization) error {
	entries := slices.Concat(k.Generators, k.Transformers, k.Validators)
	if len(entries) == 0 {
		return nil
	}
	rmf := newResMapFactory()
	for _, entry := range entries {
		if rm, err := rmf.NewResMapFromBytes([]byte(entry)); err == nil {
			if err := checkHelmGeneratorDocs(dir, rm); err != nil {
				return err
			}
			continue
		}
		if isRemoteRoot(entry) {
			return remoteRefError(entry)
		}
		full := entry
		if !filepath.IsAbs(full) {
			full = filepath.Join(dir, entry)
		}
		full = filepath.Clean(full)
		fi, err := os.Stat(full)
		if err != nil {
			continue
		}
		if fi.IsDir() {
			return fmt.Errorf("kustomize: plugin directory %q is not supported during a scan; "+
				"list plugin configs inline or by file", entry)
		}
		if err := requireContained(dir, full, "plugin config "+entry); err != nil {
			return err
		}
		data, err := g.FileSystem.ReadFile(full)
		if err != nil {
			return err
		}
		rm, err := rmf.NewResMapFromBytes(data)
		if err != nil {
			// krusty fails on the same bytes with its own error.
			continue
		}
		if err := checkHelmGeneratorDocs(dir, rm); err != nil {
			return err
		}
		g.mu.Lock()
		if g.validated == nil {
			g.validated = map[string]struct{}{}
		}
		g.validated[full] = struct{}{}
		g.mu.Unlock()
	}
	return nil
}

// checkPluginFile fails when a file that is not a kustomization holds a
// HelmChartInflationGenerator config that checkPluginEntries did not check.
// The kind is read the way krusty reads it, so no spelling of it in YAML
// gets past. A file that doesn't parse as resources is not a plugin config
// krusty could load.
func (g *chartGuardFS) checkPluginFile(path string, data []byte) error {
	g.mu.Lock()
	_, ok := g.validated[filepath.Clean(path)]
	g.mu.Unlock()
	if ok {
		return nil
	}
	rm, err := newResMapFactory().NewResMapFromBytes(data)
	if err != nil {
		return nil
	}
	for _, res := range rm.Resources() {
		if res.GetKind() == helmGeneratorKind {
			return fmt.Errorf("kustomize: %s holds a %s that is not listed by path in a kustomization's generators; "+
				"its chart cannot be checked, and charts are not downloaded during a scan", path, helmGeneratorKind)
		}
	}
	return nil
}

// checkHelmGeneratorDocs runs checkHelmCharts on every
// HelmChartInflationGenerator config in rm, with root as the plugin's root.
func checkHelmGeneratorDocs(root string, rm resmap.ResMap) error {
	for _, res := range rm.Resources() {
		if res.GetKind() != helmGeneratorKind {
			continue
		}
		raw, err := res.MarshalJSON()
		if err != nil {
			return err
		}
		var cfg helmGeneratorConfig
		if err := sigsyaml.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("kustomize: cannot read %s %s: %w", helmGeneratorKind, res.GetName(), err)
		}
		k := &kustomizeTypes.Kustomization{
			HelmGlobals: &cfg.HelmGlobals,
			HelmCharts:  []kustomizeTypes.HelmChart{cfg.HelmChart},
		}
		if err := checkHelmCharts(root, k); err != nil {
			return err
		}
	}
	return nil
}

// remoteRefError is the error for a remote reference in a kustomization.
func remoteRefError(ref string) error {
	return fmt.Errorf("kustomize: remote resource %q is not fetched during a scan", ref)
}

// checkRemoteReferences fails on the first reference of k that krusty would
// clone or download. Entries that can name a kustomization directory
// (resources, components) are checked against krusty's git URL rules, entries
// that name a file against its URL schemes. Inline patches are not paths.
func checkRemoteReferences(dir string, k *kustomizeTypes.Kustomization) error {
	for _, ref := range slices.Concat(k.Resources, k.Components) {
		// krusty reads a resource that is a local file before it tries the
		// entry as a repository, so a file such as github.com/app.yaml stays
		// local. A URL is never read from disk.
		if !strings.Contains(ref, "://") && isLocalFile(filepath.Join(dir, ref)) {
			continue
		}
		if isRemoteRoot(ref) {
			return remoteRefError(ref)
		}
	}
	files := slices.Concat(k.Crds, k.Configurations)
	for _, p := range slices.Concat(k.Patches, k.PatchesJson6902) { //nolint:staticcheck // krusty still applies the deprecated field
		files = append(files, p.Path)
	}
	rmf := newResMapFactory()
	for _, p := range k.PatchesStrategicMerge { //nolint:staticcheck // krusty still applies the deprecated field
		// krusty reads an entry that parses as resources as an inline patch.
		if _, err := rmf.NewResMapFromBytes([]byte(p)); err != nil {
			files = append(files, string(p))
		}
	}
	for _, r := range k.Replacements {
		files = append(files, r.Path)
	}
	files = append(files, k.OpenAPI["path"])
	for _, g := range k.ConfigMapGenerator {
		files = append(files, slices.Concat(g.FileSources, g.EnvSources, []string{g.EnvSource})...)
	}
	for _, g := range k.SecretGenerator {
		files = append(files, slices.Concat(g.FileSources, g.EnvSources, []string{g.EnvSource})...)
	}
	for _, f := range files {
		if isRemoteFile(f) {
			return remoteRefError(f)
		}
	}
	return nil
}

// isLocalFile reports whether p is a regular file on disk.
func isLocalFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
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

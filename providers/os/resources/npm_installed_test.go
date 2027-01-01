// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// writeNpmInstalledFixture puts the package.json files of testdata/npm-global
// into nodeModules. They were captured from the prefix of a real
// `npm install -g lodash@4.17.20 left-pad mkdirp@0.5.1 semver@7.5.0`. File
// names encode the install path: semver__yallist.json is
// semver/node_modules/yallist.
func writeNpmInstalledFixture(t *testing.T, mockFS afero.Fs, nodeModules string) {
	entries, err := os.ReadDir(filepath.Join("testdata", "npm-global"))
	require.NoError(t, err)
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join("testdata", "npm-global", e.Name()))
		require.NoError(t, err)
		rel := strings.ReplaceAll(strings.TrimSuffix(e.Name(), ".json"), "__", "/node_modules/")
		require.NoError(t, afero.WriteFile(mockFS, filepath.Join(nodeModules, rel, "package.json"), data, 0o644))
	}
}

func npmPackagesAt(t *testing.T, mockFS afero.Fs, path string) *mqlNpmPackages {
	raw, err := CreateResource(npmTestRuntime(t, mockFS), "npm.packages", map[string]*llx.RawData{"path": llx.StringData(path)})
	require.NoError(t, err)
	pkgs := raw.(*mqlNpmPackages)
	require.NoError(t, pkgs.gatherData())
	return pkgs
}

func npmPackageVersions(list []any) []string {
	res := []string{}
	for _, p := range list {
		pkg := p.(*mqlNpmPackage)
		res = append(res, pkg.Name.Data+"@"+pkg.Version.Data)
	}
	sort.Strings(res)
	return res
}

const npmProjectManifest = `{"name":"app","version":"1.0.0","dependencies":{"semver":"^7.0.0","mkdirp":"0.5.0","gone":"1.0.0"}}`

// Measured: the installed packages, from a real npm prefix. Synthetic: the project
// manifest around them, with a pin that is not what is installed and one that
// is not installed at all.
func TestNpmPackagesProjectReadsNodeModules(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeNpmInstalledFixture(t, mockFS, "/srv/app/node_modules")
	require.NoError(t, afero.WriteFile(mockFS, "/srv/app/package.json", []byte(npmProjectManifest), 0o644))

	for _, path := range []string{"/srv/app", "/srv/app/package.json"} {
		pkgs := npmPackagesAt(t, mockFS, path)
		assert.Equal(t, "app", pkgs.Root.Data.Name.Data)
		assert.Equal(t, []string{
			"left-pad@1.3.0", "lodash@4.17.20", "lru-cache@6.0.0", "minimist@0.0.8",
			"mkdirp@0.5.1", "semver@7.5.0", "yallist@4.0.0",
		}, npmPackageVersions(pkgs.List.Data), path)
		assert.Equal(t, []string{"mkdirp@0.5.1", "semver@7.5.0"}, npmPackageVersions(pkgs.DirectDependencies.Data), path)
	}
}

// Synthetic: the npm a Node.js distribution ships is itself installed.
func TestNpmPackagesAtAnInstalledPackage(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeNpmManifest(t, mockFS, "/usr/lib/node_modules/npm", "npm", "11.6.2")
	writeNpmManifest(t, mockFS, "/usr/lib/node_modules/npm/node_modules/tar", "tar", "7.5.22")
	pkgs := npmPackagesAt(t, mockFS, "/usr/lib/node_modules/npm")
	assert.Equal(t, []string{"npm@11.6.2", "tar@7.5.22"}, npmPackageVersions(pkgs.List.Data))
}

// Synthetic: a lockfile still wins over node_modules, and without either
// nothing is installed.
func TestNpmPackagesProjectWithoutNodeModulesOrWithLockfile(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mockFS, "/srv/app/package.json", []byte(`{"name":"app","dependencies":{"semver":"^7.0.0"}}`), 0o644))
	assert.Empty(t, npmPackagesAt(t, mockFS, "/srv/app").List.Data)

	writeNpmInstalledFixture(t, mockFS, "/srv/app/node_modules")
	require.NoError(t, afero.WriteFile(mockFS, "/srv/app/package-lock.json",
		[]byte(`{"name":"app","lockfileVersion":3,"packages":{"node_modules/semver":{"version":"7.6.0"}}}`), 0o644))
	assert.Equal(t, []string{"semver@7.6.0"}, npmPackageVersions(npmPackagesAt(t, mockFS, "/srv/app").List.Data))
}

// Synthetic, after the layout pnpm documents: it links each dependency into node_modules from its store in
// node_modules/.pnpm.
func TestNpmPackagesProjectLinkedDependency(t *testing.T) {
	dir := t.TempDir()
	osFS := afero.NewBasePathFs(afero.NewOsFs(), dir)
	require.NoError(t, osFS.MkdirAll("/app/node_modules/.pnpm/semver@7.5.0/node_modules/semver", 0o755))
	writeNpmManifest(t, osFS, "/app/node_modules/.pnpm/semver@7.5.0/node_modules/semver", "semver", "7.5.0")
	require.NoError(t, os.Symlink(".pnpm/semver@7.5.0/node_modules/semver", filepath.Join(dir, "app/node_modules/semver")))
	require.NoError(t, afero.WriteFile(osFS, "/app/package.json", []byte(`{"name":"app","dependencies":{"semver":"^7.0.0"}}`), 0o644))

	bom, err := collectInstalledNpmPackages(osFS, "/app/package.json")
	require.NoError(t, err)
	assert.Equal(t, []string{"semver@7.5.0"}, packageNames(bom.Transitive()))
	assert.Equal(t, []string{"semver@7.5.0"}, packageNames(bom.Direct()))
}

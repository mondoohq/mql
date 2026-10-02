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
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/fs"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

func TestNpmPackage_unique(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// create test files and directories
	err := mockFS.MkdirAll("/usr/local/lib/node_modules/generator-code", 0o755)
	require.NoError(t, err)
	err = mockFS.MkdirAll("/usr/local/lib/node_modules/yo", 0o755)
	require.NoError(t, err)

	// Read package.json files from testdata
	yoPkg, err := os.ReadFile(filepath.Join("packages", "testdata", "yo_package.json"))
	require.NoError(t, err)
	require.NotNil(t, yoPkg)

	gcPkg, err := os.ReadFile(filepath.Join("packages", "testdata", "gc_package.json"))
	require.NoError(t, err)
	require.NotNil(t, gcPkg)

	err = afero.WriteFile(mockFS, "/usr/local/lib/node_modules/generator-code/package.json", gcPkg, 0o644)
	require.NoError(t, err)
	err = afero.WriteFile(mockFS, "/usr/local/lib/node_modules/yo/package.json", yoPkg, 0o644)
	require.NoError(t, err)

	// The same name installed twice, in two global prefixes: each copy comes
	// from its own file.
	writeNpmManifest(t, mockFS, "/usr/local/lib/node_modules/yosay", "yosay", "2.0.2")
	writeNpmManifest(t, mockFS, "/usr/lib/node_modules/yosay", "yosay", "3.0.0")

	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)

	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}
	mqlNpm := &mqlNpmPackages{
		MqlRuntime: r,
	}

	// Create resources from filesystem
	err = mqlNpm.gatherData()
	require.NoError(t, err)

	// Check that we have 4 packages
	require.Equal(t, 4, len(mqlNpm.List.Data))

	// Check that the first package is yosay
	pkg2 := mqlNpm.List.Data[2].(*mqlNpmPackage)
	require.Equal(t, "yosay", pkg2.Name.Data)
	require.Equal(t, "2.0.2", pkg2.Version.Data)

	// Check that the third package is also yosay, but with a different version
	pkg3 := mqlNpm.List.Data[3].(*mqlNpmPackage)
	require.Equal(t, "yosay", pkg3.Name.Data)
	require.Equal(t, "3.0.0", pkg3.Version.Data)

	// To get the correct data, we need distinct IDs
	require.NotEqual(t, pkg2.MqlID(), pkg3.MqlID())
	require.Equal(t, "yosay/usr/local/lib/node_modules/yosay/package.json", pkg2.MqlID())
	require.Equal(t, "yosay/usr/lib/node_modules/yosay/package.json", pkg3.MqlID())
}

// writeNpmGlobalFixture installs the package.json files captured from a real
// `npm install -g lodash@4.17.20 left-pad mkdirp@0.5.1 semver@7.5.0` prefix
// into fs under /usr/local/lib/node_modules. File names encode the install
// path: semver__yallist.json is node_modules/semver/node_modules/yallist.
func writeNpmGlobalFixture(t *testing.T, mockFS afero.Fs) {
	entries, err := os.ReadDir(filepath.Join("testdata", "npm-global"))
	require.NoError(t, err)
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join("testdata", "npm-global", e.Name()))
		require.NoError(t, err)
		rel := strings.ReplaceAll(strings.TrimSuffix(e.Name(), ".json"), "__", "/node_modules/")
		dir := filepath.Join("/usr/local/lib/node_modules", rel)
		require.NoError(t, mockFS.MkdirAll(dir, 0o755))
		require.NoError(t, afero.WriteFile(mockFS, filepath.Join(dir, "package.json"), data, 0o644))
	}
	// npm links executables here; it is not a package
	require.NoError(t, mockFS.MkdirAll("/usr/local/lib/node_modules/.bin", 0o755))
}

func npmPackageVersions(list []any) map[string][]string {
	res := map[string][]string{}
	for _, p := range list {
		pkg := p.(*mqlNpmPackage)
		res[pkg.Name.Data] = append(res[pkg.Name.Data], pkg.Version.Data)
	}
	for k := range res {
		sort.Strings(res[k])
	}
	return res
}

// A global prefix has no lockfile. The packages were reported from each
// top-level package.json, with the dependency ranges it declares as versions
// (lru-cache "^6.0.0"), and the packages npm installed nested under another
// one (semver/node_modules/yallist) were never seen.
func TestNpmPackagesGlobalInstalledVersions(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeNpmGlobalFixture(t, mockFS)

	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}
	mqlNpm := &mqlNpmPackages{MqlRuntime: r}
	require.NoError(t, mqlNpm.gatherData())

	require.Equal(t, map[string][]string{
		"left-pad":  {"1.3.0"},
		"lodash":    {"4.17.20"},
		"lru-cache": {"6.0.0"},
		"minimist":  {"0.0.8"},
		"mkdirp":    {"0.5.1"},
		"semver":    {"7.5.0"},
		"yallist":   {"4.0.0"},
	}, npmPackageVersions(mqlNpm.List.Data))

	// the globally installed packages are the direct ones
	require.Equal(t, map[string][]string{
		"left-pad": {"1.3.0"},
		"lodash":   {"4.17.20"},
		"mkdirp":   {"0.5.1"},
		"semver":   {"7.5.0"},
	}, npmPackageVersions(mqlNpm.DirectDependencies.Data))

	// each package's evidence is its own package.json
	for _, p := range mqlNpm.List.Data {
		pkg := p.(*mqlNpmPackage)
		if pkg.Name.Data == "yallist" {
			require.Len(t, pkg.Files.Data, 1)
			require.Equal(t, "/usr/local/lib/node_modules/semver/node_modules/yallist/package.json",
				pkg.Files.Data[0].(*mqlPkgFileInfo).Path.Data)
		}
	}
}

// A global prefix whose node_modules/.package-lock.json records fewer packages
// than are on disk. The direct list used to come from the disk and the full
// list from the hidden lockfile, so a direct package could be missing from
// the list it is part of.
func TestNpmPackagesGlobalHiddenLockfileDirectInList(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeNpmGlobalFixture(t, mockFS)
	require.NoError(t, afero.WriteFile(mockFS, "/usr/local/lib/node_modules/.package-lock.json", []byte(`{"lockfileVersion":3,"packages":{
		"node_modules/semver": {"version": "7.5.0"},
		"node_modules/semver/node_modules/yallist": {"version": "4.0.0"}
	}}`), 0o644))

	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	mqlNpm := &mqlNpmPackages{MqlRuntime: &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}}
	require.NoError(t, mqlNpm.gatherData())

	require.Equal(t, map[string][]string{
		"semver":  {"7.5.0"},
		"yallist": {"4.0.0"},
	}, npmPackageVersions(mqlNpm.List.Data))
	require.Equal(t, map[string][]string{
		"semver": {"7.5.0"},
	}, npmPackageVersions(mqlNpm.DirectDependencies.Data))
}

// A project without a lockfile but with node_modules: the installed versions
// are reported, not the ranges in package.json.
func TestNpmPackagesProjectNodeModules(t *testing.T) {
	newRuntime := func(mockFS afero.Fs) *plugin.Runtime {
		conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
		require.NoError(t, err)
		return &plugin.Runtime{
			Resources:  &syncx.Map[plugin.Resource]{},
			Connection: conn,
			Callback:   &providerCallbacks{},
		}
	}
	manifest := []byte(`{"name":"app","version":"1.0.0","dependencies":{"semver":"^7.0.0","mkdirp":"~0.5.0"}}`)

	t.Run("node_modules without hidden lockfile", func(t *testing.T) {
		mockFS := afero.NewMemMapFs()
		writeNpmGlobalFixture(t, mockFS)
		require.NoError(t, afero.WriteFile(mockFS, "/usr/local/lib/package.json", manifest, 0o644))

		raw, err := CreateResource(newRuntime(mockFS), "npm.packages", map[string]*llx.RawData{
			"path": llx.StringData("/usr/local/lib"),
		})
		require.NoError(t, err)
		pkgs := raw.(*mqlNpmPackages)
		require.NoError(t, pkgs.gatherData())

		got := npmPackageVersions(pkgs.List.Data)
		require.Equal(t, []string{"7.5.0"}, got["semver"])
		require.Equal(t, []string{"4.0.0"}, got["yallist"])
		require.Equal(t, map[string][]string{
			"mkdirp": {"0.5.1"},
			"semver": {"7.5.0"},
		}, npmPackageVersions(pkgs.DirectDependencies.Data))
		require.Equal(t, "app", pkgs.Root.Data.Name.Data)
	})

	t.Run("hidden lockfile", func(t *testing.T) {
		mockFS := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mockFS, "/srv/app/package.json", manifest, 0o644))
		require.NoError(t, afero.WriteFile(mockFS, "/srv/app/node_modules/semver/package.json",
			[]byte(`{"name":"semver","version":"7.5.0"}`), 0o644))
		require.NoError(t, afero.WriteFile(mockFS, "/srv/app/node_modules/.package-lock.json", []byte(`{
			"name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
			"packages": {
				"node_modules/lru-cache": {"version": "10.0.0"},
				"node_modules/semver": {"version": "7.5.0"},
				"node_modules/semver/node_modules/lru-cache": {"version": "6.0.0"}
			}}`), 0o644))

		raw, err := CreateResource(newRuntime(mockFS), "npm.packages", map[string]*llx.RawData{
			"path": llx.StringData("/srv/app"),
		})
		require.NoError(t, err)
		pkgs := raw.(*mqlNpmPackages)
		require.NoError(t, pkgs.gatherData())
		// lru-cache has no package.json in this fixture: only the hidden
		// lockfile knows about it. Both installs of it are reported.
		require.Equal(t, map[string][]string{
			"lru-cache": {"10.0.0", "6.0.0"},
			"semver":    {"7.5.0"},
		}, npmPackageVersions(pkgs.List.Data))

		// each package's evidence is its install directory, the same file a
		// direct dependency is read from
		files := map[string]string{}
		for _, p := range pkgs.List.Data {
			pkg := p.(*mqlNpmPackage)
			require.Len(t, pkg.Files.Data, 1)
			files[pkg.Version.Data] = pkg.Files.Data[0].(*mqlPkgFileInfo).Path.Data
		}
		require.Equal(t, map[string]string{
			"10.0.0": "/srv/app/node_modules/lru-cache/package.json",
			"6.0.0":  "/srv/app/node_modules/semver/node_modules/lru-cache/package.json",
			"7.5.0":  "/srv/app/node_modules/semver/package.json",
		}, files)
	})

	t.Run("package.json only", func(t *testing.T) {
		mockFS := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mockFS, "/srv/app/package.json", manifest, 0o644))
		raw, err := CreateResource(newRuntime(mockFS), "npm.packages", map[string]*llx.RawData{
			"path": llx.StringData("/srv/app"),
		})
		require.NoError(t, err)
		pkgs := raw.(*mqlNpmPackages)
		require.NoError(t, pkgs.gatherData())
		// nothing is installed, and a declared range is not an installed
		// version, so nothing is listed
		require.Empty(t, npmPackageVersions(pkgs.List.Data)["semver"])
	})
}

// Synthetic: a default location holds a package; paths: [] must not reach it.
func TestNpmPackages_emptyPathsSearchesNothing(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mockFS, "/usr/local/lib/node_modules/yo/package.json",
		[]byte(`{"name": "yo", "version": "5.0.0"}`), 0o644))
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}

	defaults, err := CreateResource(r, "npm.packages", map[string]*llx.RawData{})
	require.NoError(t, err)
	defaultList := defaults.(*mqlNpmPackages).GetList()
	require.NoError(t, defaultList.Error)
	require.Len(t, defaultList.Data, 1)

	res, err := CreateResource(r, "npm.packages", map[string]*llx.RawData{
		"paths": llx.ArrayData([]any{}, types.String),
	})
	require.NoError(t, err)
	empty := res.(*mqlNpmPackages)
	assert.NotEqual(t, defaults.MqlID(), empty.MqlID())

	list := empty.GetList()
	require.NoError(t, list.Error)
	assert.Empty(t, list.Data)
	direct := empty.GetDirectDependencies()
	require.NoError(t, direct.Error)
	assert.Empty(t, direct.Data)
	assert.True(t, empty.GetRoot().IsNull())
	paths := empty.GetPaths()
	require.NoError(t, paths.Error)
	assert.Empty(t, paths.Data)
}

// The default search's id must not depend on what the defaults expand to on
// the filesystem: an imported SBOM's recording stores its npm packages under
// "npm.packages", and an id derived from the expanded paths missed it, so every
// npm package of the SBOM was dropped.
func TestNpmPackages_defaultSearchID(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// Two default locations exist, so the expanded search has several paths.
	require.NoError(t, mockFS.MkdirAll("/usr/local/lib/node_modules", 0o755))
	require.NoError(t, mockFS.MkdirAll("/app", 0o755))
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}

	defaults, err := CreateResource(r, "npm.packages", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, "npm.packages", defaults.MqlID())

	one, err := CreateResource(r, "npm.packages", map[string]*llx.RawData{
		"path": llx.StringData("/app"),
	})
	require.NoError(t, err)
	assert.Equal(t, "npm.packages//app", one.MqlID())

	empty, err := CreateResource(r, "npm.packages", map[string]*llx.RawData{
		"paths": llx.ArrayData([]any{}, types.String),
	})
	require.NoError(t, err)
	assert.Equal(t, "npm.packages/[]", empty.MqlID())
}

// Mock callbacks for testing
// These are needed during calls to CreateSharedResource
type providerCallbacks struct{}

func (p *providerCallbacks) GetData(req *plugin.DataReq) (*plugin.DataRes, error) {
	return &plugin.DataRes{
		Data: &llx.Primitive{
			Type:  string(types.Resource(req.Resource)),
			Value: []byte("not of interest"),
		},
	}, nil
}

func (p *providerCallbacks) GetRecording(req *plugin.DataReq) (*plugin.ResourceData, error) {
	res := plugin.ResourceData{}
	return &res, nil
}

func (p *providerCallbacks) Collect(req *plugin.DataRes) error {
	return nil
}

func TestCollectNpmPackagesInPaths(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(*testing.T, afero.Fs) string
		validate func(*testing.T, []*languages.Package, []*languages.Package, []string)
	}{
		{
			name: "root package.json, no lock file, no node_modules",
			setup: func(t *testing.T, mockFS afero.Fs) string {
				// Create a test project directory with package.json at root (no lock file, no node_modules)
				testProjectPath := "/app"
				err := mockFS.MkdirAll(testProjectPath, 0o755)
				require.NoError(t, err)

				// Create a simple package.json at root
				rootPackageJSON := `{
					"name": "test-app",
					"version": "1.0.0",
					"dependencies": {
						"lodash": "^4.17.21"
					}
				}`
				err = afero.WriteFile(mockFS, filepath.Join(testProjectPath, "package.json"), []byte(rootPackageJSON), 0o644)
				require.NoError(t, err)
				return testProjectPath
			},
			validate: func(t *testing.T, direct, transitive []*languages.Package, evidenceFiles []string) {
				require.Empty(t, evidenceFiles)
				require.Greater(t, len(direct), 0, "should find at least the root package")

				foundRoot := false
				for _, pkg := range direct {
					if pkg.Name == "test-app" {
						foundRoot = true
						require.Equal(t, "1.0.0", pkg.Version)
						break
					}
				}
				require.True(t, foundRoot, "should find root package 'test-app'")

				// "lodash": "^4.17.21" is declared, not installed: nothing is in node_modules
				for _, pkg := range transitive {
					require.NotEqual(t, "lodash", pkg.Name, "a declared range is not an installed package")
					require.NotEqual(t, "test-app", pkg.Name, "a project's own manifest is not an installed package")
				}
			},
		},
		{
			name: "with lock file",
			setup: func(t *testing.T, mockFS afero.Fs) string {
				// Create a test project with package-lock.json at root
				testProjectPath := "/app"
				err := mockFS.MkdirAll(testProjectPath, 0o755)
				require.NoError(t, err)

				// Create package.json at root
				rootPackageJSON := `{
					"name": "test-app",
					"version": "1.0.0"
				}`
				err = afero.WriteFile(mockFS, filepath.Join(testProjectPath, "package.json"), []byte(rootPackageJSON), 0o644)
				require.NoError(t, err)

				// Create package-lock.json at root (this should cause node_modules to be skipped)
				packageLockJSON := `{
					"name": "test-app",
					"version": "1.0.0",
					"lockfileVersion": 2
				}`
				err = afero.WriteFile(mockFS, filepath.Join(testProjectPath, "package-lock.json"), []byte(packageLockJSON), 0o644)
				require.NoError(t, err)

				// Create node_modules directory with a package (should be skipped due to lock file)
				err = mockFS.MkdirAll(filepath.Join(testProjectPath, "node_modules", "some-package"), 0o755)
				require.NoError(t, err)
				nodeModulesPackageJSON := `{
					"name": "some-package",
					"version": "2.0.0"
				}`
				err = afero.WriteFile(mockFS, filepath.Join(testProjectPath, "node_modules", "some-package", "package.json"), []byte(nodeModulesPackageJSON), 0o644)
				require.NoError(t, err)
				return testProjectPath
			},
			validate: func(t *testing.T, direct, transitive []*languages.Package, evidenceFiles []string) {
				require.Empty(t, evidenceFiles)
				require.Greater(t, len(direct), 0, "should find at least the root package")

				// Should NOT find the node_modules package (because lock file exists)
				foundNodeModulesPackage := false
				for _, pkg := range direct {
					if pkg.Name == "some-package" {
						foundNodeModulesPackage = true
						break
					}
				}
				require.False(t, foundNodeModulesPackage, "should not find node_modules package when lock file exists")
			},
		},
		{
			name: "root and node_modules, no lock file",
			setup: func(t *testing.T, mockFS afero.Fs) string {
				// Create a test project with both root package.json and node_modules
				testProjectPath := "/app"
				err := mockFS.MkdirAll(testProjectPath, 0o755)
				require.NoError(t, err)

				// Create package.json at root (no lock file)
				rootPackageJSON := `{
					"name": "test-app",
					"version": "1.0.0"
				}`
				err = afero.WriteFile(mockFS, filepath.Join(testProjectPath, "package.json"), []byte(rootPackageJSON), 0o644)
				require.NoError(t, err)

				// Create node_modules directory with a package (should be checked since no lock file)
				err = mockFS.MkdirAll(filepath.Join(testProjectPath, "node_modules", "lodash"), 0o755)
				require.NoError(t, err)

				// Read test data for a real package
				yoPkg, err := os.ReadFile(filepath.Join("packages", "testdata", "yo_package.json"))
				require.NoError(t, err)
				err = afero.WriteFile(mockFS, filepath.Join(testProjectPath, "node_modules", "lodash", "package.json"), yoPkg, 0o644)
				require.NoError(t, err)
				return testProjectPath
			},
			validate: func(t *testing.T, direct, transitive []*languages.Package, evidenceFiles []string) {
				require.Empty(t, evidenceFiles)
				// Should find packages from both root and node_modules
				require.Greater(t, len(direct)+len(transitive), 0, "should find packages from root and/or node_modules")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockFS := afero.NewMemMapFs()
			testProjectPath := tt.setup(t, mockFS)

			conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
			require.NoError(t, err)

			r := &plugin.Runtime{
				Resources:  &syncx.Map[plugin.Resource]{},
				Connection: conn,
				Callback:   &providerCallbacks{},
			}

			direct, transitive, evidenceFiles, err := collectNpmPackagesInPaths(r, conn.FileSystem(), []string{testProjectPath})
			require.NoError(t, err)

			tt.validate(t, direct, transitive, evidenceFiles)
		})
	}
}

// TestCollectNpmPackagesInPaths_filtering tests the filtering logic for non-existent paths
func TestCollectNpmPackagesInPaths_skipsNoneExistentPaths(t *testing.T) {
	mockFS := afero.NewMemMapFs()

	// Create a valid path with package.json
	validPath := "/app1"
	err := mockFS.MkdirAll(validPath, 0o755)
	require.NoError(t, err)

	rootPackageJSON := `{
		"name": "test-app-1",
		"version": "1.0.0"
	}`
	err = afero.WriteFile(mockFS, filepath.Join(validPath, "package.json"), []byte(rootPackageJSON), 0o644)
	require.NoError(t, err)

	// Create another valid path with package.json
	validPath2 := "/app2"
	err = mockFS.MkdirAll(validPath2, 0o755)
	require.NoError(t, err)

	rootPackageJSON2 := `{
		"name": "test-app-2",
		"version": "2.0.0"
	}`
	err = afero.WriteFile(mockFS, filepath.Join(validPath2, "package.json"), []byte(rootPackageJSON2), 0o644)
	require.NoError(t, err)

	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)

	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}

	// Test with multiple paths: some exist, some don't
	// This tests the filtering logic in collectNpmPackages and hasLockfile
	paths := []string{
		validPath,            // exists
		"/nonexistent/path1", // doesn't exist
		validPath2,           // exists
		"/nonexistent/path2", // doesn't exist
		"/another/missing",   // doesn't exist
	}

	direct, _, evidenceFiles, err := collectNpmPackagesInPaths(r, conn.FileSystem(), paths)
	require.NoError(t, err)
	require.Empty(t, evidenceFiles)

	// Should find packages from existing paths only
	require.Greater(t, len(direct), 0, "should find packages from existing paths")

	// Verify we found both valid packages
	foundApp1 := false
	foundApp2 := false
	for _, pkg := range direct {
		if pkg.Name == "test-app-1" {
			foundApp1 = true
			require.Equal(t, "1.0.0", pkg.Version)
		}
		if pkg.Name == "test-app-2" {
			foundApp2 = true
			require.Equal(t, "2.0.0", pkg.Version)
		}
	}
	require.True(t, foundApp1, "should find test-app-1 from valid path")
	require.True(t, foundApp2, "should find test-app-2 from valid path")
}

func TestNpmScriptsManifest(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mockFS, "/app/package.json", []byte(`{"scripts":{"test":"jest"}}`), 0o644))
	require.NoError(t, afero.WriteFile(mockFS, "/app/package-lock.json", []byte(`{}`), 0o644))
	require.NoError(t, mockFS.MkdirAll("/empty", 0o755))

	require.Equal(t, "/app/package.json", npmScriptsManifest(mockFS, "/app"))
	require.Equal(t, "/app/package.json", npmScriptsManifest(mockFS, "/app/package.json"))
	require.Equal(t, "/app/package.json", npmScriptsManifest(mockFS, "/app/package-lock.json"))
	require.Equal(t, "", npmScriptsManifest(mockFS, "/empty"))
	require.Equal(t, "", npmScriptsManifest(mockFS, "/missing/package.json"))
	require.Equal(t, "", npmScriptsManifest(mockFS, ""))
}

// A bare npm.packages searches the default locations and has no single
// package.json. scripts used to read the empty path and fail with
// "unexpected end of JSON input" on every host.
func TestNpmPackagesScripts(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mockFS, "/app/package.json",
		[]byte(`{"name":"app","scripts":{"postinstall":"node setup.js"}}`), 0o644))
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	newRuntime := func() *plugin.Runtime {
		return &plugin.Runtime{
			Resources:  &syncx.Map[plugin.Resource]{},
			Connection: conn,
			Callback:   &providerCallbacks{},
		}
	}

	t.Run("default search", func(t *testing.T) {
		raw, err := CreateResource(newRuntime(), "npm.packages", nil)
		require.NoError(t, err)
		scripts := raw.(*mqlNpmPackages).GetScripts()
		require.NoError(t, scripts.Error)
		require.Nil(t, scripts.Data)
	})

	t.Run("a project directory", func(t *testing.T) {
		raw, err := CreateResource(newRuntime(), "npm.packages", map[string]*llx.RawData{
			"path": llx.StringData("/app"),
		})
		require.NoError(t, err)
		scripts := raw.(*mqlNpmPackages).GetScripts()
		require.NoError(t, scripts.Error)
		require.Equal(t, map[string]any{"postinstall": "node setup.js"}, scripts.Data)
	})
}

// The default search skips directories without a lockfile quietly, but must not
// treat a lockfile it cannot parse the same way.
func TestCollectNpmPackagesErrorKinds(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	require.NoError(t, mockFS.MkdirAll("/srv/empty", 0o755))
	require.NoError(t, afero.WriteFile(mockFS, "/srv/broken/yarn.lock", []byte("__metadata:\n  version: 8\n\"x@npm:1.0.0\":\n  version: [\n"), 0o644))
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}

	_, err = collectNpmPackages(r, mockFS, "/srv/empty")
	require.ErrorIs(t, err, errNoNpmManifest)

	_, err = collectNpmPackages(r, mockFS, "/srv/broken")
	require.Error(t, err)
	require.NotErrorIs(t, err, errNoNpmManifest)
}

// A yarn.lock from yarn 1 with mixed quoted/unquoted entry headers, and one
// from yarn 4, both read through npm.packages.
func TestNpmPackagesYarnLock(t *testing.T) {
	for _, lock := range []string{"classic-multispec-yarn.lock", "berry-yarn.lock"} {
		t.Run(lock, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("languages", "javascript", "yarnlock", "testdata", lock))
			require.NoError(t, err)
			mockFS := afero.NewMemMapFs()
			require.NoError(t, afero.WriteFile(mockFS, "/srv/app/yarn.lock", data, 0o644))
			conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
			require.NoError(t, err)
			r := &plugin.Runtime{
				Resources:  &syncx.Map[plugin.Resource]{},
				Connection: conn,
				Callback:   &providerCallbacks{},
			}
			raw, err := CreateResource(r, "npm.packages", map[string]*llx.RawData{
				"path": llx.StringData("/srv/app"),
			})
			require.NoError(t, err)
			pkgs := raw.(*mqlNpmPackages)
			require.NoError(t, pkgs.gatherData())

			found := false
			for _, p := range pkgs.List.Data {
				pkg := p.(*mqlNpmPackage)
				if pkg.Name.Data == "lodash" && pkg.Version.Data == "4.17.20" {
					found = true
				}
			}
			require.True(t, found, "lodash 4.17.20 is in the lockfile")
		})
	}
}

// The default npm search missed the global packages of every Node version nvm
// installs (npm -g under nvm puts them in ~/.nvm/versions/node/<v>/lib), and
// projects in /home/<user>/app other than /home/node/app, so a check that no
// vulnerable lodash is installed passed on a host that had it. Fails if either
// default is dropped, or if /home/node/app is listed twice and its packages
// reported twice.
func TestNpmDefaultsFindNvmGlobalsAndHomeApps(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	write := func(p, content string) {
		require.NoError(t, afero.WriteFile(mockFS, p, []byte(content), 0o644))
	}
	write("/home/ubuntu/.nvm/versions/node/v20.18.0/lib/node_modules/lodash/package.json", `{"name":"lodash","version":"4.17.20"}`)
	write("/root/.nvm/versions/node/v22.11.0/lib/node_modules/left-pad/package.json", `{"name":"left-pad","version":"1.3.0"}`)
	write("/home/alice/app/package.json", `{"name":"alice-app","version":"1.0.0"}`)
	write("/home/node/app/package.json", `{"name":"node-app","version":"2.0.0"}`)

	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}

	direct, transitive, _, err := collectNpmPackagesInPaths(r, conn.FileSystem(), unixNpmPaths)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"lodash@4.17.20",
		"left-pad@1.3.0",
		"alice-app@1.0.0",
		"node-app@2.0.0",
	}, packageNames(direct))
	// the apps' own manifests name the projects, not installed packages
	assert.ElementsMatch(t, []string{"lodash@4.17.20", "left-pad@1.3.0"}, packageNames(transitive))
}

// npm11PackageJSON is the start of the package.json nodejs24-npm installs on Fedora 44.
const npm11PackageJSON = `{
  "version": "11.16.0",
  "name": "npm",
  "description": "a package manager for JavaScript"
}`

func npmTestRuntime(t *testing.T, mockFS afero.Fs) *plugin.Runtime {
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	return &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}
}

func TestCollectNpmPackagesInPaths_fedoraVersionedNodeModules(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// Fedora 44: /usr/lib/node_modules is empty, nodejs24-npm lives in
	// /usr/lib/node_modules_24
	require.NoError(t, mockFS.MkdirAll("/usr/lib/node_modules", 0o755))
	require.NoError(t, afero.WriteFile(mockFS, "/usr/lib/node_modules_24/npm/package.json", []byte(npm11PackageJSON), 0o644))
	require.NoError(t, afero.WriteFile(mockFS, "/usr/lib/node_modules_24/@scope/tool/package.json", []byte(`{"name":"@scope/tool","version":"1.2.3"}`), 0o644))
	// a file directly in the directory is not a package
	require.NoError(t, afero.WriteFile(mockFS, "/usr/lib/node_modules_24/.package-lock.json", []byte(`{}`), 0o644))

	r := npmTestRuntime(t, mockFS)
	direct, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"npm@11.16.0", "@scope/tool@1.2.3"}, packageNames(direct))
	assert.ElementsMatch(t, []string{"npm@11.16.0", "@scope/tool@1.2.3"}, packageNames(transitive))
}

func TestCollectNpmPackagesInPaths_rhel10LinkedNodeModulesOnce(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// RHEL 10: /usr/lib/node_modules -> node_modules_22, so the same npm is
	// visible under both names and must be reported once
	npm10 := []byte(`{"name":"npm","version":"10.9.8"}`)
	require.NoError(t, afero.WriteFile(mockFS, "/usr/lib/node_modules/npm/package.json", npm10, 0o644))
	require.NoError(t, afero.WriteFile(mockFS, "/usr/lib/node_modules_22/npm/package.json", npm10, 0o644))

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.Equal(t, []string{"npm@10.9.8"}, packageNames(direct))
}

func TestCollectNpmPackagesInPaths_differentVersionsInBothDirs(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// two nodejs streams side by side: each npm is a separate install
	require.NoError(t, afero.WriteFile(mockFS, "/usr/lib/node_modules/npm/package.json", []byte(`{"name":"npm","version":"10.9.8"}`), 0o644))
	require.NoError(t, afero.WriteFile(mockFS, "/usr/lib/node_modules_24/npm/package.json", []byte(npm11PackageJSON), 0o644))

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"npm@10.9.8", "npm@11.16.0"}, packageNames(direct))
}

func writeNpmManifest(t *testing.T, fs afero.Fs, dir, name, version string) []byte {
	t.Helper()
	data := []byte(`{"name":"` + name + `","version":"` + version + `"}`)
	require.NoError(t, afero.WriteFile(fs, dir+"/package.json", data, 0o644))
	return data
}

func TestCollectNpmPackagesInPaths_debianModuleRoots(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// Debian 11: arch-independent modules and npm in /usr/share/nodejs, the
	// rest in /usr/lib/nodejs (names and versions from a Debian 11 host)
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/npm", "npm", "7.5.2")
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/node-gyp", "node-gyp", "7.1.2")
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/@types/node", "@types/node", "14.14.20")
	writeNpmManifest(t, mockFS, "/usr/lib/nodejs/extend", "extend", "3.0.2")
	// @npmcli/node_modules links to npm/node_modules, it is not a package
	require.NoError(t, mockFS.MkdirAll("/usr/share/nodejs/@npmcli/node_modules", 0o755))
	// a global npm install beside them
	writeNpmManifest(t, mockFS, "/usr/local/lib/node_modules/semver", "semver", "7.5.0")

	r := npmTestRuntime(t, mockFS)
	direct, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	installed := []string{
		"npm@7.5.2", "node-gyp@7.1.2", "@types/node@14.14.20", "extend@3.0.2", "semver@7.5.0",
	}
	assert.ElementsMatch(t, installed, packageNames(direct))
	assert.ElementsMatch(t, installed, packageNames(transitive))
}

func TestCollectNpmPackagesInPaths_debian9LibNodejs(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// Debian 9: node-lodash and node-semver install into /usr/lib/nodejs
	writeNpmManifest(t, mockFS, "/usr/lib/nodejs/lodash", "lodash", "4.16.6")
	writeNpmManifest(t, mockFS, "/usr/lib/nodejs/semver", "semver", "5.3.0")

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, []string{"/usr/lib/nodejs"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"lodash@4.16.6", "semver@5.3.0"}, packageNames(direct))
}

func TestCollectNpmPackagesInPaths_debianAliasesReportedOnce(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// Debian links gyp -> node-gyp and lodash-es/package.json ->
	// ../lodash/package.json, so both aliases carry the sibling's manifest
	gyp := writeNpmManifest(t, mockFS, "/usr/share/nodejs/node-gyp", "node-gyp", "7.1.2")
	require.NoError(t, afero.WriteFile(mockFS, "/usr/share/nodejs/gyp/package.json", gyp, 0o644))
	lodash := writeNpmManifest(t, mockFS, "/usr/share/nodejs/lodash", "lodash", "4.17.21")
	require.NoError(t, afero.WriteFile(mockFS, "/usr/share/nodejs/lodash-es/package.json", lodash, 0o644))
	// a directory whose manifest names another package that is not installed
	// under its own name is still reported
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/duplexer2", "duplexer3", "0.1.4")

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, []string{"/usr/share/nodejs"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"node-gyp@7.1.2", "lodash@4.17.21", "duplexer3@0.1.4"}, packageNames(direct))
}

func TestCollectNpmPackagesInPaths_debianPackageWithUpstreamLockfile(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// Debian 12's node-browserslist ships upstream's pnpm-lock.yaml next to
	// package.json; the installed package is what package.json describes
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/browserslist", "browserslist", "4.21.4")
	require.NoError(t, afero.WriteFile(mockFS, "/usr/share/nodejs/browserslist/pnpm-lock.yaml", []byte(`lockfileVersion: 5.4

specifiers:
  '@logux/eslint-config': ^47.2.0
  c8: ^7.12.0
  caniuse-lite: ^1.0.30001400
`), 0o644))

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.Equal(t, []string{"browserslist@4.21.4"}, packageNames(direct))
}

// Fails if a module root package's pinned dependencies are listed: lodash-cli
// pins lodash 4.17.20, which no directory on the host holds, and
// npm.packages.list.none(name == "lodash" && version == "4.17.20") fails on a
// host without it.
func TestCollectNpmPackagesInPaths_debianPinnedDependenciesAreNotInstalled(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// Measured: Ubuntu 26.10, 2026-12-05. lodash-cli's manifest (from
	// node-lodash 4.18.1+dfsg1-2, trimmed to the fields read) and the glob and
	// semver siblings it pins older versions of; closure-compiler and
	// uglify-js are not installed at all.
	require.NoError(t, afero.WriteFile(mockFS, "/usr/share/nodejs/lodash-cli/package.json", []byte(`{
  "name": "lodash-cli",
  "version": "4.17.21",
  "description": "The Lodash command-line interface.",
  "license": "MIT",
  "author": "John-David Dalton <john.david.dalton@gmail.com>",
  "dependencies": {
    "closure-compiler": "0.2.12",
    "glob": "7.1.1",
    "lodash": "4.17.20",
    "semver": "5.3.0",
    "uglify-js": "2.7.5"
  },
  "devDependencies": {
    "babel-cli": "^6.18.0",
    "qunitjs": "2.1.0"
  }
}`), 0o644))
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/glob", "glob", "13.0.6")
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/semver", "semver", "7.7.4")

	r := npmTestRuntime(t, mockFS)
	direct, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	installed := []string{"lodash-cli@4.17.21", "glob@13.0.6", "semver@7.7.4"}
	assert.ElementsMatch(t, installed, packageNames(direct))
	assert.ElementsMatch(t, installed, packageNames(transitive))
}

// A project without a lockfile: what is installed in node_modules is reported
// once, from its own directory. Neither the project's pins nor those inside an
// installed package are packages of their own.
// Synthetic: no target showed this; names and versions are invented.
func TestCollectNpmPackagesInPaths_nodeModulesPinsAreNotInstalled(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mockFS, "/srv/app/package.json",
		[]byte(`{"name":"app","version":"1.0.0","dependencies":{"left":"2.0.0","right":"^1.0.0"}}`), 0o644))
	require.NoError(t, afero.WriteFile(mockFS, "/srv/app/node_modules/left/package.json",
		[]byte(`{"name":"left","version":"2.0.0","dependencies":{"right":"1.0.0"}}`), 0o644))
	writeNpmManifest(t, mockFS, "/srv/app/node_modules/right", "right", "1.4.0")

	r := npmTestRuntime(t, mockFS)
	_, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, []string{"/srv/app"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"left@2.0.0", "right@1.4.0"}, packageNames(transitive))
}

// Fails if /usr/lib64 is dropped from unixNpmPaths: on SLES and openSUSE
// Leap the npm bundled with each nodejs package is the only npm on the host,
// and npm.packages.list.none(name == "npm") passes.
func TestCollectNpmPackagesInPaths_suseLib64BundledNpm(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	// SLES 16.0 with nodejs22 and nodejs24: no /usr/lib/node_modules, each
	// npm in /usr/lib64/node_modules/npm<major> (versions from those hosts)
	writeNpmManifest(t, mockFS, "/usr/lib64/node_modules/npm22", "npm", "10.9.8")
	writeNpmManifest(t, mockFS, "/usr/lib64/node_modules/npm24", "npm", "11.16.0")

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"npm@10.9.8", "npm@11.16.0"}, packageNames(direct))
}

// The npm that ships with Node.js has no lockfile: its dependencies are
// installed in npm/node_modules, each with a package.json that declares its
// own dependencies as ranges ("debug": "4"). Only installed versions are listed.
func TestCollectNpmPackagesInPaths_bundledNpmDeclaredRanges(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	npmDir := "/opt/nodejs/lib/node_modules/npm"
	writeManifest := func(dir, manifest string) {
		require.NoError(t, afero.WriteFile(mockFS, dir+"/package.json", []byte(manifest), 0o644))
	}
	writeManifest(npmDir, `{"name":"npm","version":"11.6.2","dependencies":{"tar":"^7.5.1","semver":"^7.7.2"}}`)
	writeManifest(npmDir+"/node_modules/agent-base", `{"name":"agent-base","version":"7.1.4","dependencies":{"debug":"4"}}`)
	writeManifest(npmDir+"/node_modules/https-proxy-agent", `{"name":"https-proxy-agent","version":"7.0.6","dependencies":{"agent-base":"^7.1.2","debug":"^4.3.4"}}`)
	writeNpmManifest(t, mockFS, npmDir+"/node_modules/debug", "debug", "4.4.3")
	writeNpmManifest(t, mockFS, npmDir+"/node_modules/tar", "tar", "7.5.22")

	r := npmTestRuntime(t, mockFS)
	direct, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, []string{npmDir})
	require.NoError(t, err)

	// npm is the package at the path; what it installed under its
	// node_modules are its dependencies
	assert.ElementsMatch(t, []string{"npm@11.6.2"}, packageNames(direct))
	assert.ElementsMatch(t, []string{"agent-base@7.1.4", "https-proxy-agent@7.0.6", "debug@4.4.3", "tar@7.5.22"}, packageNames(transitive))
	for _, pkg := range append(direct, transitive...) {
		assert.NotContains(t, pkg.Version, "^", pkg.Name)
		assert.NotContains(t, pkg.Version, "~", pkg.Name)
		assert.Regexp(t, `^\d+\.\d+\.\d+`, pkg.Version, pkg.Name)
	}
}

// Measured: Solaris 11.4.86, runtime/nodejs/nodejs-22 22.15.1 from IPS,
// 2026-12-05: `npm root -g` is /usr/nodejs/22/lib/node_modules, holding npm
// 10.9.2 and corepack 0.32.0. Fails if /usr/nodejs/*/lib is dropped from
// unixNpmPaths: npm.packages.list was empty on that host.
func TestCollectNpmPackagesInPaths_solarisNodeStreams(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeNpmManifest(t, mockFS, "/usr/nodejs/22/lib/node_modules/npm", "npm", "10.9.2")
	writeNpmManifest(t, mockFS, "/usr/nodejs/22/lib/node_modules/corepack", "corepack", "0.32.0")

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"npm@10.9.2", "corepack@0.32.0"}, packageNames(direct))
}

// Fails if a global package's own node_modules is not searched: semver
// 7.5.4's lru-cache 6.0.0 and npm's bundled modules are on disk only there,
// and npm.packages.list.none(name == "lru-cache" && version == "6.0.0")
// passed on a host that had it. Also fails if the nested packages are listed
// as direct dependencies, or a scoped package's own node_modules is skipped.
func TestCollectNpmPackagesInPaths_globalPackagesNestedNodeModules(t *testing.T) {
	// Measured: Ubuntu 27.04 daily, 2026-12-10. `npm ls -g --all --parseable`
	// for /usr/local (npm install -g semver@7.5.4 @google/gemini-cli) and for
	// the ubuntu user's nvm Node.js v22.24.0 (npm install -g chalk@4.1.2),
	// each path's package.json trimmed to name and version; npm's 186 bundled
	// modules trimmed to the @isaacs/cliui subtree and tar.
	mockFS := afero.NewMemMapFs()
	tree := map[string][2]string{
		"/usr/local/lib/node_modules/semver":                                                                               {"semver", "7.5.4"},
		"/usr/local/lib/node_modules/semver/node_modules/lru-cache":                                                        {"lru-cache", "6.0.0"},
		"/usr/local/lib/node_modules/semver/node_modules/yallist":                                                          {"yallist", "4.0.0"},
		"/usr/local/lib/node_modules/@google/gemini-cli":                                                                   {"@google/gemini-cli", "0.73.0"},
		"/usr/local/lib/node_modules/@google/gemini-cli/node_modules/@github/keytar":                                       {"@github/keytar", "7.10.6"},
		"/usr/local/lib/node_modules/@google/gemini-cli/node_modules/node-addon-api":                                       {"node-addon-api", "8.9.2"},
		"/usr/local/lib/node_modules/@google/gemini-cli/node_modules/node-pty":                                             {"node-pty", "1.0.0"},
		"/usr/local/lib/node_modules/@google/gemini-cli/node_modules/nan":                                                  {"nan", "2.30.0"},
		"/usr/local/lib/node_modules/@openai/codex":                                                                        {"@openai/codex", "0.176.0"},
		"/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64":                                   {"@openai/codex", "0.176.0-linux-x64"},
		"/home/ubuntu/.nvm/versions/node/v22.24.0/lib/node_modules/chalk":                                                  {"chalk", "4.1.2"},
		"/home/ubuntu/.nvm/versions/node/v22.24.0/lib/node_modules/chalk/node_modules/has-flag":                            {"has-flag", "4.0.0"},
		"/home/ubuntu/.nvm/versions/node/v22.24.0/lib/node_modules/npm":                                                    {"npm", "10.9.9"},
		"/home/ubuntu/.nvm/versions/node/v22.24.0/lib/node_modules/npm/node_modules/tar":                                   {"tar", "7.5.22"},
		"/home/ubuntu/.nvm/versions/node/v22.24.0/lib/node_modules/npm/node_modules/@isaacs/cliui":                         {"@isaacs/cliui", "8.0.2"},
		"/home/ubuntu/.nvm/versions/node/v22.24.0/lib/node_modules/npm/node_modules/@isaacs/cliui/node_modules/strip-ansi": {"strip-ansi", "7.2.0"},
	}
	for dir, nv := range tree {
		writeNpmManifest(t, mockFS, dir, nv[0], nv[1])
	}

	r := npmTestRuntime(t, mockFS)
	direct, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"semver@7.5.4", "@google/gemini-cli@0.73.0", "@openai/codex@0.176.0", "chalk@4.1.2", "npm@10.9.9",
	}, packageNames(direct))
	assert.ElementsMatch(t, []string{
		"semver@7.5.4", "lru-cache@6.0.0", "yallist@4.0.0",
		"@google/gemini-cli@0.73.0", "@github/keytar@7.10.6", "node-addon-api@8.9.2", "node-pty@1.0.0", "nan@2.30.0",
		"@openai/codex@0.176.0", "@openai/codex@0.176.0-linux-x64",
		"chalk@4.1.2", "has-flag@4.0.0",
		"npm@10.9.9", "tar@7.5.22", "@isaacs/cliui@8.0.2", "strip-ansi@7.2.0",
	}, packageNames(transitive))

	// each nested copy carries its own manifest as evidence
	for _, pkg := range transitive {
		if pkg.Name == "lru-cache" {
			require.Len(t, pkg.EvidenceList, 1)
			assert.Equal(t, "/usr/local/lib/node_modules/semver/node_modules/lru-cache/package.json", pkg.EvidenceList[0].Value)
		}
	}
}

// Fails if a node_modules directory given as the search path is not searched
// below each package, or if Debian's module directories are: those hold over
// 1,500 packages and one more round trip each doubles a scan over SSH.
// Synthetic: no target showed a nested package in both kinds of root at once.
func TestCollectNpmPackagesInPaths_nestedNodeModulesOfModuleRoots(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeNpmManifest(t, mockFS, "/usr/lib/node_modules_24/npm", "npm", "11.16.0")
	writeNpmManifest(t, mockFS, "/usr/lib/node_modules_24/npm/node_modules/tar", "tar", "7.5.1")
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/npm", "npm", "9.2.0")
	writeNpmManifest(t, mockFS, "/usr/share/nodejs/npm/node_modules/proc-log", "proc-log", "5.0.0")

	r := npmTestRuntime(t, mockFS)
	_, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, []string{"/usr/lib/node_modules_24", "/usr/share/nodejs"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"npm@11.16.0", "tar@7.5.1", "npm@9.2.0"}, packageNames(transitive))
}

// Fails if a Debian module root is not searched below a package that declares
// bundled dependencies: npm.packages listed only npm, corepack and yarn on
// dhi.io/node:22-debian13-dev, leaving out the 140 modules bundled in npm.
// Also fails if packages that declare none are searched.
func TestCollectNpmPackagesInPaths_debianModuleRootBundledDependencies(t *testing.T) {
	// Measured: dhi.io/node:22-debian13-dev (linux/amd64), 2026-12-14,
	// /usr/lib/nodejs. Manifests trimmed to name, version and
	// bundleDependencies (npm's list cut to two of its 65 entries).
	mockFS := afero.NewMemMapFs()
	const npmDir = "/usr/lib/nodejs/npm"
	require.NoError(t, afero.WriteFile(mockFS, npmDir+"/package.json",
		[]byte(`{"name":"npm","version":"11.21.3","bundleDependencies":["@npmcli/arborist","tar"]}`), 0o644))
	writeNpmManifest(t, mockFS, npmDir+"/node_modules/tar", "tar", "7.5.21")
	writeNpmManifest(t, mockFS, npmDir+"/node_modules/@npmcli/arborist", "@npmcli/arborist", "9.9.4")
	writeNpmManifest(t, mockFS, npmDir+"/node_modules/minimatch", "minimatch", "10.2.5+dhi.1")
	writeNpmManifest(t, mockFS, npmDir+"/node_modules/tinyglobby", "tinyglobby", "0.2.17")
	writeNpmManifest(t, mockFS, npmDir+"/node_modules/tinyglobby/node_modules/picomatch", "picomatch", "4.0.4")
	writeNpmManifest(t, mockFS, "/usr/lib/nodejs/corepack", "corepack", "0.37.0")
	writeNpmManifest(t, mockFS, "/usr/lib/nodejs/yarn", "yarn", "1.22.22")
	// Synthetic: a package that declares no bundles is not searched below,
	// whatever is there
	writeNpmManifest(t, mockFS, "/usr/lib/nodejs/yarn/node_modules/left-pad", "left-pad", "1.3.0")

	r := npmTestRuntime(t, mockFS)
	direct, transitive, _, err := collectNpmPackagesInPaths(r, mockFS, []string{"/usr/lib/nodejs"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"npm@11.21.3", "corepack@0.37.0", "yarn@1.22.22"}, packageNames(direct))
	assert.ElementsMatch(t, []string{
		"npm@11.21.3", "corepack@0.37.0", "yarn@1.22.22",
		"tar@7.5.21", "@npmcli/arborist@9.9.4", "minimatch@10.2.5+dhi.1", "tinyglobby@0.2.17", "picomatch@4.0.4",
	}, packageNames(transitive))
}

// Fails if /usr/share/node_modules is dropped from unixNpmPaths: yarn and
// corepack were missing from npm.packages on dhi.io/node:22-alpine3.24-dev.
func TestCollectNpmPackagesInPaths_usrShareNodeModules(t *testing.T) {
	// Measured: dhi.io/node:22-alpine3.24-dev (linux/amd64), 2026-12-14
	mockFS := afero.NewMemMapFs()
	writeNpmManifest(t, mockFS, "/usr/lib/node_modules/npm", "npm", "11.21.3")
	writeNpmManifest(t, mockFS, "/usr/share/node_modules/yarn", "yarn", "1.22.22")
	writeNpmManifest(t, mockFS, "/usr/share/node_modules/corepack", "corepack", "0.37.0")

	r := npmTestRuntime(t, mockFS)
	direct, _, _, err := collectNpmPackagesInPaths(r, mockFS, unixNpmPaths)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"npm@11.21.3", "yarn@1.22.22", "corepack@0.37.0"}, packageNames(direct))
}

// A Windows asset is searched with Windows paths only and any other asset with
// Unix paths only. On Windows the target resolves /Users/* and /home/* to
// C:\Users and probes every profile, one WinRM round trip each.
func TestNpmSearchPaths(t *testing.T) {
	for _, p := range npmSearchPaths(true) {
		assert.Regexp(t, `^[A-Z]:\\`, p)
	}
	for _, p := range npmSearchPaths(false) {
		assert.True(t, strings.HasPrefix(p, "/"), p)
	}
	assert.Contains(t, npmSearchPaths(true), `C:\Users\*\AppData\Roaming\npm`)
	assert.Contains(t, npmSearchPaths(false), "/usr/local/lib")
}

func TestDefaultNpmPaths_windowsSystemProfile(t *testing.T) {
	// npm install -g run as LocalSystem installs into the SYSTEM profile,
	// which is not under C:\Users
	assert.Contains(t, npmSearchPaths(true), `C:\Windows\System32\config\systemprofile\AppData\Roaming\npm`)
}

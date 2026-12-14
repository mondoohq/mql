// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const gitSHA = "5555555555555555555555555555555555555555"

func readLockfileFile(t *testing.T, path string) *Lockfile {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	l, err := ReadLockfile(f)
	require.NoError(t, err)
	return l
}

func sortedStrings(s []string) []string {
	return slices.Sorted(slices.Values(s))
}

func nameVersions(pkgs []ResolvedPackage) []string {
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, p.Name+"@"+p.Version)
	}
	return out
}

// TestClosure walks the same workspace written as lockfile 5.4, 6.0 and 9.0:
// a peer-suffixed package, an alias, a git dependency, a link: to another
// importer, and a dependency cycle.
func TestClosure(t *testing.T) {
	// Synthetic: the shapes each lockfile version writes for these
	// dependencies, built as one graph so the closures can be compared.
	for _, file := range []string{"testdata/closure-v5.yaml", "testdata/closure-v6.yaml", "testdata/closure-v9.yaml"} {
		t.Run(file, func(t *testing.T) {
			l := readLockfileFile(t, file)

			assert.Equal(t, []string{"accepts@1.3.8", "express@4.18.2"}, sortedStrings(nameVersions(l.Closure(".", false))))
			assert.Equal(t, []string{"accepts@1.3.8", "express@4.18.2", "typescript@5.0.0"}, sortedStrings(nameVersions(l.Closure(".", true))))

			// packages/a links packages/b, whose dependencies (not its dev
			// dependencies) it installs.
			assert.Equal(t,
				[]string{"git-dep@2.0.0", "react-dom@18.2.0", "react@18.2.0", "string-width@4.2.3"},
				sortedStrings(nameVersions(l.Closure("packages/a", false))))
			// cyc-a and cyc-b depend on each other.
			assert.Equal(t,
				[]string{"cyc-a@1.0.0", "cyc-b@1.0.0", "git-dep@2.0.0", "react-dom@18.2.0", "react@18.2.0", "string-width@4.2.3"},
				sortedStrings(nameVersions(l.Closure("packages/a", true))))

			assert.Equal(t, []string{"git-dep@2.0.0", "typescript@5.0.0"}, sortedStrings(nameVersions(l.Closure("packages/b", true))))

			assert.Nil(t, l.Closure("packages/missing", true))

			// Every key is one the lockfile has.
			for _, p := range l.Closure("packages/a", true) {
				assert.True(t, l.has(p.Key), p.Key)
			}
		})
	}
}

func TestClosureKeys(t *testing.T) {
	// Synthetic: see TestClosure.
	tests := []struct {
		file string
		keys []string
	}{
		{"testdata/closure-v5.yaml", []string{
			"/cyc-a/1.0.0", "/cyc-b/1.0.0", "/react-dom/18.2.0_react@18.2.0", "/react/18.2.0", "/string-width/4.2.3",
			"github.com/example/git-dep/" + gitSHA,
		}},
		{"testdata/closure-v6.yaml", []string{
			"/cyc-a@1.0.0", "/cyc-b@1.0.0", "/react-dom@18.2.0(react@18.2.0)", "/react@18.2.0", "/string-width@4.2.3",
			"github.com/example/git-dep/" + gitSHA,
		}},
		{"testdata/closure-v9.yaml", []string{
			"cyc-a@1.0.0", "cyc-b@1.0.0",
			"git-dep@git+ssh://git@example.com/example/git-dep.git#" + gitSHA,
			"react-dom@18.2.0(react@18.2.0)", "react@18.2.0", "string-width@4.2.3",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			l := readLockfileFile(t, tt.file)
			var got []string
			for _, p := range l.Closure("packages/a", true) {
				got = append(got, p.Key)
			}
			assert.Equal(t, tt.keys, got, "sorted by key")
		})
	}
}

func TestDependencyKey(t *testing.T) {
	// Synthetic: see TestClosure.
	v5 := readLockfileFile(t, "testdata/closure-v5.yaml")
	v6 := readLockfileFile(t, "testdata/closure-v6.yaml")
	v9 := readLockfileFile(t, "testdata/closure-v9.yaml")

	tests := []struct {
		l         *Lockfile
		name, ref string
		key       string
	}{
		{v5, "express", "4.18.2", "/express/4.18.2"},
		{v5, "react-dom", "18.2.0_react@18.2.0", "/react-dom/18.2.0_react@18.2.0"},
		{v5, "string-width-cjs", "/string-width/4.2.3", "/string-width/4.2.3"},
		{v5, "git-dep", "github.com/example/git-dep/" + gitSHA, "github.com/example/git-dep/" + gitSHA},
		{v5, "b", "link:../b", ""},

		{v6, "express", "4.18.2", "/express@4.18.2"},
		{v6, "react-dom", "18.2.0(react@18.2.0)", "/react-dom@18.2.0(react@18.2.0)"},
		{v6, "string-width-cjs", "/string-width@4.2.3", "/string-width@4.2.3"},
		{v6, "git-dep", "github.com/example/git-dep/" + gitSHA, "github.com/example/git-dep/" + gitSHA},
		{v6, "local", "file:../local", "file:../local"},
		{v6, "b", "link:../b", ""},

		{v9, "express", "4.18.2", "express@4.18.2"},
		{v9, "@types/node", "20.10.0", "@types/node@20.10.0"},
		{v9, "react-dom", "18.2.0(react@18.2.0)", "react-dom@18.2.0(react@18.2.0)"},
		{v9, "string-width-cjs", "string-width@4.2.3", "string-width@4.2.3"},
		{v9, "scoped-alias", "@scope/x@1.0.0", "@scope/x@1.0.0"},
		// The git user's "@" follows a ":": a location, not a key.
		{v9, "git-dep", "git+ssh://git@example.com/example/git-dep.git#" + gitSHA, "git-dep@git+ssh://git@example.com/example/git-dep.git#" + gitSHA},
		{v9, "tarball", "https://example.com/tarball.tgz", "tarball@https://example.com/tarball.tgz"},
		{v9, "local", "file:../local", "local@file:../local"},
		{v9, "b", "link:../b", ""},

		{v9, "", "1.0.0", ""},
		{v9, "a", "", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.key, tt.l.DependencyKey(tt.name, tt.ref), "v%v %s: %s", tt.l.Version(), tt.name, tt.ref)
	}
}

// TestDependencyKeyFallsBack: a value of the other shape than its lockfile
// version writes still finds the package the lockfile has.
func TestDependencyKeyFallsBack(t *testing.T) {
	// Synthetic: a 6.0 key written without its leading "/".
	l := readLockfile(t, "lockfileVersion: '6.0'\npackages:\n  odd@1.0.0:\n    resolution: {integrity: sha512-x}\n")
	assert.Equal(t, "odd@1.0.0", l.DependencyKey("x", "odd@1.0.0"))
	assert.Equal(t, "/odd@2.0.0", l.DependencyKey("odd", "2.0.0"), "the key the version writes, when neither is present")
}

func TestIdentify(t *testing.T) {
	// Synthetic: see TestClosure.
	v5 := readLockfileFile(t, "testdata/closure-v5.yaml")
	v6 := readLockfileFile(t, "testdata/closure-v6.yaml")
	v9 := readLockfileFile(t, "testdata/closure-v9.yaml")
	git9 := readLockfileFile(t, "testdata/v9-git-urls.yaml")

	tests := []struct {
		l             *Lockfile
		key           string
		name, version string
	}{
		{v5, "/react-dom/18.2.0_react@18.2.0", "react-dom", "18.2.0"},
		{v5, "github.com/example/git-dep/" + gitSHA, "git-dep", "2.0.0"},
		{v6, "/react-dom@18.2.0(react@18.2.0)", "react-dom", "18.2.0"},
		{v6, "github.com/example/git-dep/" + gitSHA, "git-dep", "2.0.0"},
		{v9, "react-dom@18.2.0(react@18.2.0)", "react-dom", "18.2.0"},
		{v9, "git-dep@git+ssh://git@example.com/example/git-dep.git#" + gitSHA, "git-dep", "2.0.0"},
		{git9, "a@git+ssh://git@example.com:2222/org/a.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a", "1.0.0"},
		// Not in the lockfile: what the key says, and no version for a
		// location.
		{v9, "missing@1.0.0", "missing", "1.0.0"},
		{v9, "missing@git+https://example.com/m.git#abc", "missing", ""},
		{v6, "github.com/example/missing/abc", "", ""},
		{v9, "", "", ""},
	}
	for _, tt := range tests {
		name, version := tt.l.Identify(tt.key)
		assert.Equal(t, tt.name, name, tt.key)
		assert.Equal(t, tt.version, version, tt.key)
	}
}

// TestReadLockfileTopLevelDependencies reads a single-project lockfile before
// 9, which lists its dependencies at the top level, as the importer ".".
func TestReadLockfileTopLevelDependencies(t *testing.T) {
	// Synthetic: the shapes pnpm 7 (5.4) and pnpm 8 (6.0) write without a
	// workspace.
	v5 := readLockfile(t, `lockfileVersion: 5.4
specifiers:
  a: ^1.0.0
  b: ^2.0.0
dependencies:
  a: 1.0.0
devDependencies:
  b: 2.0.0
packages:
  /a/1.0.0:
    resolution: {integrity: sha512-a}
    dependencies:
      c: 3.0.0
  /b/2.0.0:
    resolution: {integrity: sha512-b}
    dev: true
  /c/3.0.0:
    resolution: {integrity: sha512-c}
`)
	assert.Equal(t, []string{"a@1.0.0", "c@3.0.0"}, nameVersions(v5.Closure(".", false)))
	assert.Equal(t, []string{"a@1.0.0", "b@2.0.0", "c@3.0.0"}, nameVersions(v5.Closure(".", true)))

	v6 := readLockfile(t, `lockfileVersion: '6.0'
dependencies:
  a:
    specifier: ^1.0.0
    version: 1.0.0
optionalDependencies:
  o:
    specifier: ^1.0.0
    version: 1.0.0
packages:
  /a@1.0.0:
    resolution: {integrity: sha512-a}
  /o@1.0.0:
    resolution: {integrity: sha512-o}
    optional: true
`)
	assert.Equal(t, ImporterDependency{Specifier: "^1.0.0", Version: "1.0.0"}, v6.Importers["."].Dependencies["a"])
	assert.Equal(t, []string{"a@1.0.0", "o@1.0.0"}, nameVersions(v6.Closure(".", false)))
}

// TestClosureKeepsUnresolved: a lockfile that names a dependency's package
// without an entry for it, as a hand-edited or partially merged one can,
// still installs that package. Closure keeps it, marked Unresolved, with the
// name and version its key states, and walks no further from it.
func TestClosureKeepsUnresolved(t *testing.T) {
	// Synthetic: an importer dependency (@scope/gone) and a transitive one
	// (accepts, through express) whose keys have no package entry.
	tests := []struct {
		file string
		want []ResolvedPackage
	}{
		{"testdata/closure-unresolved-v6.yaml", []ResolvedPackage{
			{Key: "/@scope/gone@2.0.0", Name: "@scope/gone", Version: "2.0.0", Unresolved: true},
			{Key: "/accepts@1.3.8", Name: "accepts", Version: "1.3.8", Unresolved: true},
			{Key: "/express@4.18.2", Name: "express", Version: "4.18.2"},
			{Key: "/ms@2.1.3", Name: "ms", Version: "2.1.3"},
		}},
		{"testdata/closure-unresolved-v9.yaml", []ResolvedPackage{
			{Key: "@scope/gone@2.0.0", Name: "@scope/gone", Version: "2.0.0", Unresolved: true},
			{Key: "accepts@1.3.8", Name: "accepts", Version: "1.3.8", Unresolved: true},
			{Key: "express@4.18.2", Name: "express", Version: "4.18.2"},
			{Key: "ms@2.1.3", Name: "ms", Version: "2.1.3"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			l := readLockfileFile(t, tt.file)
			assert.Equal(t, tt.want, l.Closure(".", true))
		})
	}
}

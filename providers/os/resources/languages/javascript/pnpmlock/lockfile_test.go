// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readLockfile(t *testing.T, s string) *Lockfile {
	t.Helper()
	l, err := ReadLockfile(strings.NewReader(s))
	require.NoError(t, err)
	return l
}

// TestReadLockfileSkipsTheEnvironmentDocument reads a pnpm 10 lockfile whose
// first document is pnpm's environment: the Lockfile holds the second
// document's importers and packages, and none of the first's.
func TestReadLockfileSkipsTheEnvironmentDocument(t *testing.T) {
	// Measured: n8n a2dc875f pnpm-lock.yaml, reduced as described in
	// extractor_test.go.
	f, err := os.Open("testdata/v9-environment.yaml")
	require.NoError(t, err)
	defer f.Close()

	l, err := ReadLockfile(f)
	require.NoError(t, err)
	assert.Equal(t, "9.0", l.LockfileVersion)
	assert.Equal(t, 9.0, l.Version())
	assert.Equal(t, map[string]Importer{
		".": {DevDependencies: map[string]ImporterDependency{
			"@biomejs/biome": {Specifier: "^1.9.0", Version: "1.9.0"},
		}},
	}, l.Importers)
	assert.ElementsMatch(t, []string{"@1password/connect@1.4.2", "@aashutoshrathi/word-wrap@1.2.6"},
		keys(l.Packages), "pnpm's own @pnpm/exe.* packages are in the environment document only")
	require.Len(t, l.environment, 1)
}

// TestReadLockfileSnapshots reads lockfile 9's dependency graph.
func TestReadLockfileSnapshots(t *testing.T) {
	// Measured: bun 299bb1ca, test/cli/install/migration/pnpm/
	// v9-git-urls-and-orphan/pnpm-lock.yaml (MIT), copied with the
	// TOKEN:x-oauth-basic userinfo shortened to TOKEN, which a secret scanner
	// does not read as a credential.
	f, err := os.Open("testdata/v9-git-urls.yaml")
	require.NoError(t, err)
	defer f.Close()

	l, err := ReadLockfile(f)
	require.NoError(t, err)
	require.NotEmpty(t, l.Snapshots)
	for key := range l.Snapshots {
		_, ok := l.Packages[key]
		assert.True(t, ok, "snapshot %q has a packages entry", key)
	}
}

func TestReadLockfileShapes(t *testing.T) {
	// Synthetic: a 5.x importer writes a bare version where later lockfiles
	// write {specifier, version}; no target in this repository showed it.
	t.Run("importer dependency as a bare version", func(t *testing.T) {
		l := readLockfile(t, "lockfileVersion: 5.4\nimporters:\n  packages/a:\n    dependencies:\n      lodash: 4.17.21\n")
		assert.Equal(t, 5.4, l.Version())
		assert.Equal(t, "4.17.21", l.Importers["packages/a"].Dependencies["lodash"].Version)
		assert.Empty(t, l.Importers["packages/a"].Dependencies["lodash"].Specifier)
	})

	// Synthetic: the install-script and resolution fields.
	t.Run("requiresBuild and resolutions", func(t *testing.T) {
		l := readLockfile(t, `lockfileVersion: '6.0'
packages:
  /esbuild@0.19.0:
    resolution: {integrity: sha512-x}
    requiresBuild: true
    optional: true
  /local@1.0.0:
    resolution: {directory: ../local, type: directory}
`)
		assert.True(t, l.Packages["/esbuild@0.19.0"].RequiresBuild)
		assert.True(t, l.Packages["/esbuild@0.19.0"].Optional)
		assert.False(t, l.Packages["/local@1.0.0"].RequiresBuild)
		assert.Equal(t, Resolution{Directory: "../local", Type: "directory"}, l.Packages["/local@1.0.0"].Resolution)
	})

	// Synthetic: two lockfile documents are merged, not the last one kept.
	t.Run("lockfile documents merge", func(t *testing.T) {
		l := readLockfile(t, `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1.0.0, version: 1.0.0}
packages:
  a@1.0.0: {resolution: {integrity: sha512-a}}
---
lockfileVersion: '9.0'
importers:
  packages/b:
    dependencies:
      b: {specifier: ^2.0.0, version: 2.0.0}
packages:
  b@2.0.0: {resolution: {integrity: sha512-b}}
`)
		assert.ElementsMatch(t, []string{".", "packages/b"}, keys(l.Importers))
		assert.ElementsMatch(t, []string{"a@1.0.0", "b@2.0.0"}, keys(l.Packages))
	})

	t.Run("malformed document fails the file", func(t *testing.T) {
		_, err := ReadLockfile(strings.NewReader("lockfileVersion: '9.0'\n---\npackages: [\n"))
		assert.Error(t, err)
	})
}

func TestLockfileVersion(t *testing.T) {
	// Synthetic: each type yaml decodes lockfileVersion into.
	assert.Equal(t, 5.4, (&Lockfile{LockfileVersion: 5.4}).Version())
	assert.Equal(t, 5.0, (&Lockfile{LockfileVersion: 5}).Version())
	assert.Equal(t, 6.0, (&Lockfile{LockfileVersion: "6.0"}).Version())
	assert.Equal(t, 0.0, (&Lockfile{}).Version())
	assert.Equal(t, 0.0, (&Lockfile{LockfileVersion: "unknown"}).Version())
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

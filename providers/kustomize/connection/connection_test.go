// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// A directory with a kustomization.yaml that fails YAML parsing used
// to be silently swallowed: loadKustomizations fell through to a
// subdir scan, returned [], and the connection saw "no kustomization
// found." Now the parse error propagates so the operator sees what's
// actually wrong.
func TestLoadKustomizations_MalformedRootPropagates(t *testing.T) {
	_, err := loadKustomizations("../testdata/malformed")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoKustomization),
		"a parse error must not look like ErrNoKustomization (which only means \"no file here\")")
}

// Sanity check the sentinel: a directory with no kustomization
// filename at any of the recognized names still produces ErrNoKustomization.
func TestLoadSingleKustomization_NoFileReturnsSentinel(t *testing.T) {
	_, err := loadSingleKustomization("../testdata/empty-dir")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNoKustomization))
}

// The basic fixture still loads (regression for the sentinel refactor).
func TestLoadKustomizations_BasicFixtureStillWorks(t *testing.T) {
	entries, err := loadKustomizations("../testdata/basic")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "../testdata/basic", entries[0].Path)
}

// A one-level subdir scan silently missed the canonical Kustomize layout:
// base/ alongside overlays/<env>/, where the real deployment overlays live
// two levels below the root. Pointing at the root found only base/ and
// dropped every overlay. The scan now recurses.
func TestLoadKustomizations_RecursesIntoNestedOverlays(t *testing.T) {
	entries, err := loadKustomizations("../testdata/nested-overlays")
	require.NoError(t, err)

	got := map[string]bool{}
	for _, e := range entries {
		got[e.Path] = true
	}
	assert.Truef(t, got["../testdata/nested-overlays/base"], "base should be discovered, got %v", got)
	assert.Truef(t, got["../testdata/nested-overlays/overlays/dev"], "dev overlay (depth 2) should be discovered, got %v", got)
	assert.Truef(t, got["../testdata/nested-overlays/overlays/prod"], "prod overlay (depth 2) should be discovered, got %v", got)
	assert.Len(t, entries, 3)
}

// Synthetic: a base at the scanned root with overlays below it, the common
// layout of a repository that keeps its base in the root directory. Every
// overlay is an entry, and so is a component nested in one.
func TestLoadKustomizations_DescendsBelowAKustomization(t *testing.T) {
	tmp := t.TempDir()
	kust := []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n")
	component := []byte("apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n")
	prod := filepath.Join(tmp, "overlays", "prod")
	staging := filepath.Join(tmp, "overlays", "staging")
	extra := filepath.Join(prod, "components", "extra")
	require.NoError(t, os.MkdirAll(extra, 0o755))
	require.NoError(t, os.MkdirAll(staging, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "kustomization.yaml"), kust, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(prod, "kustomization.yaml"), kust, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(staging, "kustomization.yaml"), kust, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(extra, "kustomization.yaml"), component, 0o644))

	entries, err := loadKustomizations(tmp)
	require.NoError(t, err)
	var paths []string
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	assert.Equal(t, []string{tmp, prod, extra, staging}, paths)
}

// Synthetic: a kustomization below the root that won't parse fails the
// connection, naming every broken directory, instead of dropping it.
func TestLoadKustomizations_MalformedNestedFails(t *testing.T) {
	tmp := t.TempDir()
	kust := []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n")
	base := filepath.Join(tmp, "base")
	prod := filepath.Join(tmp, "overlays", "prod")
	dup := filepath.Join(tmp, "overlays", "dup")
	for _, d := range []string{base, prod, dup} {
		require.NoError(t, os.MkdirAll(d, 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(base, "kustomization.yaml"), kust, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(prod, "kustomization.yaml"), []byte("resourcez:\n  - ../../base\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dup, "kustomization.yaml"), kust, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dup, "kustomization.yml"), kust, 0o644))

	entries, err := loadKustomizations(tmp)
	require.Error(t, err)
	assert.Nil(t, entries)
	assert.Contains(t, err.Error(), "kustomization in "+prod+":")
	assert.Contains(t, err.Error(), "found multiple kustomization files under "+dup)
	assert.NotContains(t, err.Error(), base)
}

// FixKustomization reconciles deprecated field aliases into the modern
// fields. Without it the raw-field accessors silently omit entries declared
// with the older syntax (bases, imageTags, singular env).
func TestLoadSingleKustomization_MergesDeprecatedFields(t *testing.T) {
	entry, err := loadSingleKustomization("../testdata/deprecated-fields")
	require.NoError(t, err)
	k := entry.Kustomization

	assert.Contains(t, k.Resources, "../base", "bases: entry should be merged into resources")

	require.Len(t, k.Images, 1, "imageTags: entry should be merged into images")
	assert.Equal(t, "nginx", k.Images[0].Name)
	assert.Equal(t, "1.2.3", k.Images[0].NewTag)

	require.Len(t, k.ConfigMapGenerator, 1)
	assert.Contains(t, k.ConfigMapGenerator[0].EnvSources, "config.env",
		"singular env: should be merged into envs")
}

// NewKustomizeConnection used to deref asset.Connections[0] unconditionally;
// passing a nil asset or one with no connections now produces a clear error
// instead of a runtime panic.
func TestNewKustomizeConnection_NilAssetRejected(t *testing.T) {
	_, err := NewKustomizeConnection(0, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least one connection")
}

func TestNewKustomizeConnection_NoConnectionsRejected(t *testing.T) {
	_, err := NewKustomizeConnection(0, &inventory.Asset{}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least one connection")
}

// The cleaned-path discovery means entry.Path always matches conn.Path()
// regardless of whether the caller passes "./foo", "./foo/", or "foo".
func TestNewKustomizeConnection_PathIsCleaned(t *testing.T) {
	cases := []string{
		"../testdata/basic",
		"../testdata/basic/",
		"./../testdata/basic",
	}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			conn, err := NewKustomizeConnection(0, &inventory.Asset{
				Connections: []*inventory.Config{
					{Options: map[string]string{"path": in}},
				},
			}, nil)
			require.NoError(t, err)
			require.Len(t, conn.Kustomizations(), 1)
			// conn.Path() and the entry path should always agree —
			// they're both derived from the same cleaned input.
			assert.Equal(t, conn.Path(), conn.Kustomizations()[0].Path,
				"entry.Path must equal conn.Path() to keep cache keys stable")
		})
	}
}

// Subdir scan must skip hidden dirs (.git, .terraform) and a short list of
// well-known noise dirs (node_modules, vendor, …). A misconfigured path at
// a repo root would otherwise spend file handles on dirs that can't
// contain a kustomization.
func TestLoadKustomizations_SkipsHiddenAndNoiseDirs(t *testing.T) {
	tmp := t.TempDir()
	// Put no kustomization in the root so we trigger the subdir scan.
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, ".git"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "node_modules"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "vendor"), 0o755))
	// Put a malformed kustomization.yaml in each — if the scan visited
	// them, the warn log would fire. We can't assert log output directly,
	// but we can assert the scan returns cleanly (no entries) without
	// inspecting these dirs.
	bad := []byte("not: [valid: yaml")
	for _, name := range []string{".git", "node_modules", "vendor"} {
		require.NoError(t, os.WriteFile(
			filepath.Join(tmp, name, "kustomization.yaml"),
			bad, 0o644))
	}

	// Add one legitimate subdir with a real kustomization so the scan
	// has something to find — proves the skip-list only filters noise.
	realDir := filepath.Join(tmp, "real")
	require.NoError(t, os.MkdirAll(realDir, 0o755))
	require.NoError(t, os.WriteFile(
		filepath.Join(realDir, "kustomization.yaml"),
		[]byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"),
		0o644))

	entries, err := loadKustomizations(tmp)
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the real subdir should be discovered")
	assert.Equal(t, realDir, entries[0].Path)
}

// BUG 8: two recognized kustomization filenames in one directory. The loader
// took whichever read first, so mql reported that file's static fields while
// `kustomize build` (and therefore the `resources` accessor) hard-errors with
// "Found multiple kustomization files under: ..." — a directory reported as
// half-valid. Mirror kustomize and refuse the directory outright.
func TestLoadSingleKustomization_MultipleFilesIsAnError(t *testing.T) {
	dir := t.TempDir()
	body := "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte(body), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Kustomization"), []byte(body), 0o600))

	_, err := loadSingleKustomization(dir)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoKustomization),
		"an ambiguous directory is not the same as an empty one")
	assert.Contains(t, err.Error(), "multiple kustomization files")
}

// A single recognized filename that is not the default still loads.
func TestLoadSingleKustomization_AlternateFilenameStillLoads(t *testing.T) {
	dir := t.TempDir()
	body := "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: alt\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yml"), []byte(body), 0o600))

	entry, err := loadSingleKustomization(dir)
	require.NoError(t, err)
	assert.Equal(t, "alt", entry.Kustomization.Namespace)
}

// Synthetic: a cloned repository checked out into a temporary directory, with
// a kustomization at the repository root and two overlays below it. The
// reported paths are relative to the checkout, while Dir keeps the on-disk
// location every read uses.
func TestRelativizePaths(t *testing.T) {
	root := t.TempDir()
	entries, err := loadKustomizations("../testdata/nested-overlays")
	require.NoError(t, err)
	require.Len(t, entries, 3)

	// Re-root the fixture entries under the fake checkout.
	for _, e := range entries {
		rel, err := filepath.Rel("../testdata", e.Dir)
		require.NoError(t, err)
		e.Dir = filepath.Join(root, rel)
		e.Path = e.Dir
	}
	entries = append(entries, &KustomizationEntry{Path: root, Dir: root})

	require.NoError(t, relativizePaths(entries, root))
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Path)
		assert.True(t, filepath.IsAbs(e.Dir), "Dir stays the on-disk path")
	}
	assert.Equal(t, []string{
		"nested-overlays/base",
		"nested-overlays/overlays/dev",
		"nested-overlays/overlays/prod",
		".",
	}, got)
}

// Local scans report the directory as found, and Dir matches it.
func TestLoadKustomizations_LocalPathAndDirAgree(t *testing.T) {
	entries, err := loadKustomizations("../testdata/nested-overlays")
	require.NoError(t, err)
	require.Len(t, entries, 3)
	assert.Equal(t, filepath.Join("../testdata/nested-overlays", "base"), entries[0].Path)
	for _, e := range entries {
		assert.Equal(t, e.Path, e.Dir)
	}
}

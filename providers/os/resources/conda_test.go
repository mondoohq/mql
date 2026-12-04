// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// condaMetaJSON is the part of a conda-meta record the parser reads, in the
// shape micromamba 2.10.0 writes it.
func condaMetaJSON(name, version string) []byte {
	return []byte(`{"build": "hef77f89_4", "channel": "conda-forge", "name": "` + name + `", "version": "` + version + `"}`)
}

func writeCondaPkg(t *testing.T, fs afero.Fs, prefix, name, version string) {
	writeMemFSFile(t, fs, prefix+"/conda-meta/"+name+"-"+version+"-hef77f89_4.json", condaMetaJSON(name, version))
}

// condaPackagePaths runs conda.packages without a path on fs and returns the
// conda-meta file each package was read from.
func condaPackagePaths(t *testing.T, fs afero.Fs) []string {
	rt := memFSRuntime(t, fs)
	res, err := CreateResource(rt, "conda.packages", map[string]*llx.RawData{})
	require.NoError(t, err)
	r := res.(*mqlCondaPackages)
	require.NoError(t, r.gatherData())
	var paths []string
	for _, p := range r.List.Data {
		pkg := p.(*mqlCondaPackage)
		require.Len(t, pkg.Files.Data, 1)
		paths = append(paths, pkg.Name.Data+"@"+pkg.Version.Data+" "+pkg.Files.Data[0].(*mqlPkgFileInfo).Path.Data)
	}
	return paths
}

func TestCondaPackagesSearchesNamedEnvironments(t *testing.T) {
	// Measured: SLES 16.0 micromamba env, from the issue report. Reproduced on
	// SLES 16.0 (bci-base:16.0) with micromamba 2.10.0 on 2026-12-04:
	// `micromamba create -y -p ~/miniconda3/envs/demo zlib` as root, then
	// `micromamba create -y -n rootenv zlib`, which lands in micromamba's
	// default root prefix. Both are recorded in ~/.conda/environments.txt.
	fs := afero.NewMemMapFs()
	writeCondaPkg(t, fs, "/root/miniconda3/envs/demo", "zlib", "1.3.2")
	writeCondaPkg(t, fs, "/root/miniconda3/envs/demo", "libzlib", "1.3.2")
	writeCondaPkg(t, fs, "/root/.local/share/mamba/envs/rootenv", "zlib", "1.3.2")
	require.NoError(t, fs.MkdirAll("/root/.local/share/mamba/pkgs", 0o755))

	assert.ElementsMatch(t, []string{
		"libzlib@1.3.2 /root/miniconda3/envs/demo/conda-meta/libzlib-1.3.2-hef77f89_4.json",
		"zlib@1.3.2 /root/miniconda3/envs/demo/conda-meta/zlib-1.3.2-hef77f89_4.json",
		"zlib@1.3.2 /root/.local/share/mamba/envs/rootenv/conda-meta/zlib-1.3.2-hef77f89_4.json",
	}, condaPackagePaths(t, fs))
}

func TestCondaSearchPrefixes(t *testing.T) {
	t.Run("base prefix and its envs under every install location", func(t *testing.T) {
		// Synthetic: one base install per distribution; no target showed all of them.
		fs := afero.NewMemMapFs()
		for _, dir := range []string{
			"/opt/conda",
			"/opt/miniforge3/envs/ml",
			"/opt/mambaforge/envs/a",
			"/home/alice/miniforge3/envs/web",
			"/home/bob/micromamba/envs/data",
			"/home/bob/.local/share/mamba/envs/tools",
		} {
			require.NoError(t, fs.MkdirAll(dir, 0o755))
		}
		afs := &afero.Afero{Fs: fs}
		assert.ElementsMatch(t, []string{
			"/opt/conda",
			"/opt/miniforge3",
			"/opt/miniforge3/envs/ml",
			"/opt/mambaforge",
			"/opt/mambaforge/envs/a",
			"/home/alice/miniforge3",
			"/home/alice/miniforge3/envs/web",
			"/home/bob/micromamba",
			"/home/bob/micromamba/envs/data",
			"/home/bob/.local/share/mamba",
			"/home/bob/.local/share/mamba/envs/tools",
		}, condaSearchPrefixes(afs))
	})

	t.Run("only one level of envs, no walk", func(t *testing.T) {
		// Synthetic: environments nested deeper than envs/* and a conda-meta in
		// an unlisted directory are not searched.
		fs := afero.NewMemMapFs()
		writeCondaPkg(t, fs, "/root/miniconda3/envs/demo/envs/nested", "zlib", "1.3.2")
		writeCondaPkg(t, fs, "/srv/project", "zlib", "1.3.2")
		writeMemFSFile(t, fs, "/root/miniconda3/envs/not-an-env", []byte("file"))
		afs := &afero.Afero{Fs: fs}
		assert.Equal(t, []string{"/root/miniconda3", "/root/miniconda3/envs/demo"}, condaSearchPrefixes(afs))
	})

	t.Run("environments.txt adds prefixes outside the default locations", func(t *testing.T) {
		// Measured: environments.txt micromamba 2.10.0 wrote on SLES 16.0 after
		// creating ~/miniconda3/envs/demo, the named env rootenv and the env
		// /srv/envs/custom (2026-12-04). The stale entry is synthetic: conda
		// keeps a deleted environment's line until it rewrites the file.
		fs := afero.NewMemMapFs()
		writeMemFSFile(t, fs, "/root/.conda/environments.txt", []byte(
			"/root/miniconda3/envs/demo\n/root/.local/share/mamba/envs/rootenv\n/srv/envs/custom\n/srv/envs/deleted\n"))
		for _, dir := range []string{"/root/miniconda3/envs/demo", "/root/.local/share/mamba/envs/rootenv", "/srv/envs/custom"} {
			require.NoError(t, fs.MkdirAll(dir, 0o755))
		}
		afs := &afero.Afero{Fs: fs}
		assert.Equal(t, []string{
			"/root/miniconda3",
			"/root/miniconda3/envs/demo",
			"/root/.local/share/mamba",
			"/root/.local/share/mamba/envs/rootenv",
			"/srv/envs/custom",
		}, condaSearchPrefixes(afs))
	})

	t.Run("nothing installed", func(t *testing.T) {
		// Synthetic: a host with no conda at all.
		afs := &afero.Afero{Fs: afero.NewMemMapFs()}
		assert.Empty(t, condaSearchPrefixes(afs))
	})
}

func TestParseCondaEnvironmentsTxt(t *testing.T) {
	// Synthetic: blank lines, comments, surrounding whitespace, a trailing
	// slash and a relative path.
	got := parseCondaEnvironmentsTxt("\n# comment\n  /opt/envs/a  \r\n/opt/envs/b/\nrelative/env\n")
	assert.Equal(t, []string{"/opt/envs/a", "/opt/envs/b/"}, got)
	assert.Empty(t, parseCondaEnvironmentsTxt(""))
}

func TestCondaPackagesListsAnEnvironmentOnce(t *testing.T) {
	// Synthetic: the env is found under envs/ and again through
	// environments.txt, written with a trailing slash.
	fs := afero.NewMemMapFs()
	writeCondaPkg(t, fs, "/home/u/miniconda3/envs/demo", "zlib", "1.3.2")
	writeMemFSFile(t, fs, "/home/u/.conda/environments.txt", []byte("/home/u/miniconda3/envs/demo/\n"))
	assert.Equal(t, []string{
		"zlib@1.3.2 /home/u/miniconda3/envs/demo/conda-meta/zlib-1.3.2-hef77f89_4.json",
	}, condaPackagePaths(t, fs))
}

func TestDedupeCondaPrefixes(t *testing.T) {
	// Measured: on the SLES 16.0 test host, ~/anaconda3 was made a symlink to
	// ~/miniconda3 (2026-12-04), so both names reach the same envs/demo.
	prefixes := []string{
		"/root/miniconda3",
		"/root/miniconda3/envs/demo",
		"/root/anaconda3",
		"/root/anaconda3/envs/demo",
		"/srv/envs/custom",
	}
	real := map[string]string{
		"/root/miniconda3":           "/root/miniconda3",
		"/root/miniconda3/envs/demo": "/root/miniconda3/envs/demo",
		"/root/anaconda3":            "/root/miniconda3",
		"/root/anaconda3/envs/demo":  "/root/miniconda3/envs/demo",
		// /srv/envs/custom could not be resolved and keeps its own name.
	}
	assert.Equal(t, []string{"/root/miniconda3", "/root/miniconda3/envs/demo", "/srv/envs/custom"}, dedupeCondaPrefixes(prefixes, real))
}

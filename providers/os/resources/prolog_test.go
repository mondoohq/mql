// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

// prologPacksRuntime is a Debian-family host holding files, with a
// directory entry for every parent directory so the mock can list them.
func prologPacksRuntime(t *testing.T, files map[string]string) *plugin.Runtime {
	t.Helper()
	data := map[string]*mock.MockFileData{}
	for p, content := range files {
		data[p] = fileEntry(p, content)
		for dir := path.Dir(p); dir != "/"; dir = path.Dir(dir) {
			if _, ok := data[dir]; !ok {
				data[dir] = dirEntry(dir)
			}
		}
	}
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix"}},
	}, mock.WithData(&mock.TomlData{Files: data}))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// prologPackagesFound returns name@version -> pack.pl path for every pack
// prolog.packages lists, and the directories it reports as files.
func prologPackagesFound(t *testing.T, runtime *plugin.Runtime) (map[string]string, []string) {
	t.Helper()
	raw, err := CreateResource(runtime, "prolog.packages", map[string]*llx.RawData{})
	require.NoError(t, err)
	r := raw.(*mqlPrologPackages)
	list := r.GetList()
	require.NoError(t, list.Error)
	got := map[string]string{}
	for _, entry := range list.Data {
		pkg := entry.(*mqlPrologPackage)
		files := pkg.Files.Data
		require.Len(t, files, 1)
		got[pkg.Name.Data+"@"+pkg.Version.Data] = files[0].(*mqlPkgFileInfo).Path.Data
	}
	var dirs []string
	for _, f := range r.GetFiles().Data {
		dirs = append(dirs, f.(*mqlPkgFileInfo).Path.Data)
	}
	return got, dirs
}

// Measured: Ubuntu 24.04, swipl 9.0.4 (swi-prolog-nox), 2026-12-04. As root,
// `pack_install(func, [interactive(false)])` put func and its dependencies
// function_expansion and list_util into /root/.local/share/swi-prolog/pack;
// as alice, `pack_install(regex, ...)` put regex into
// /home/alice/.local/share/swi-prolog/pack; as root,
// `pack_install(typedef, [global(true), ...])` put typedef into
// /usr/local/share/swi-prolog/pack. Names and versions are from those pack.pl
// files.
func TestPrologPackages_perUserAndSystemPacks(t *testing.T) {
	runtime := prologPacksRuntime(t, map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" +
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
			"alice:x:1001:1001::/home/alice:/bin/sh\n",
		"/root/.local/share/swi-prolog/pack/func/pack.pl":               "name(func).\nversion('0.4.2').\n",
		"/root/.local/share/swi-prolog/pack/function_expansion/pack.pl": "name(function_expansion).\nversion('0.1.2').\n",
		"/root/.local/share/swi-prolog/pack/list_util/pack.pl":          "name(list_util).\nversion('0.13.0').\n",
		"/home/alice/.local/share/swi-prolog/pack/regex/pack.pl":        regexPackPl,
		"/usr/local/share/swi-prolog/pack/typedef/pack.pl":              "name(typedef).\nversion('0.1.9').\n",
	})

	got, dirs := prologPackagesFound(t, runtime)
	assert.Equal(t, map[string]string{
		"func@0.4.2":               "/root/.local/share/swi-prolog/pack/func/pack.pl",
		"function_expansion@0.1.2": "/root/.local/share/swi-prolog/pack/function_expansion/pack.pl",
		"list_util@0.13.0":         "/root/.local/share/swi-prolog/pack/list_util/pack.pl",
		"regex@0.3.3":              "/home/alice/.local/share/swi-prolog/pack/regex/pack.pl",
		"typedef@0.1.9":            "/usr/local/share/swi-prolog/pack/typedef/pack.pl",
	}, got)
	assert.ElementsMatch(t, []string{
		"/usr/local/share/swi-prolog/pack",
		"/root/.local/share/swi-prolog/pack",
		"/home/alice/.local/share/swi-prolog/pack",
	}, dirs)
}

// Synthetic: SWI-Prolog before 8.1.15 installed packs into ~/lib/swipl/pack
// (app_data in boot/toplevel.pl); no target with such a release was scanned.
func TestPrologPackages_preXDGUserPacks(t *testing.T) {
	runtime := prologPacksRuntime(t, map[string]string{
		"/etc/passwd": "alice:x:1001:1001::/home/alice:/bin/sh\n",
		"/home/alice/lib/swipl/pack/func/pack.pl": "name(func).\nversion('0.4.2').\n",
	})

	got, dirs := prologPackagesFound(t, runtime)
	assert.Equal(t, map[string]string{
		"func@0.4.2": "/home/alice/lib/swipl/pack/func/pack.pl",
	}, got)
	assert.Equal(t, []string{"/home/alice/lib/swipl/pack"}, dirs)
}

// Synthetic: a container image without /etc/passwd has no user homes; its
// system packs are still listed.
func TestPrologPackages_noUserHomes(t *testing.T) {
	runtime := prologPacksRuntime(t, map[string]string{
		"/usr/share/swi-prolog/pack/func/pack.pl": "name(func).\nversion('0.4.2').\n",
	})

	got, dirs := prologPackagesFound(t, runtime)
	assert.Equal(t, map[string]string{
		"func@0.4.2": "/usr/share/swi-prolog/pack/func/pack.pl",
	}, got)
	assert.Equal(t, []string{"/usr/share/swi-prolog/pack"}, dirs)
}

// Synthetic: covers the directory list itself, which the scans above cannot
// tell apart from a list that repeats a directory.
func TestPrologPackDirs(t *testing.T) {
	t.Run("unix homes, one spelled with a trailing slash", func(t *testing.T) {
		assert.Equal(t, []string{
			"/usr/lib/swi-prolog/pack",
			"/usr/local/share/swi-prolog/pack",
			"/usr/share/swi-prolog/pack",
			"/root/.local/share/swi-prolog/pack",
			"/root/lib/swipl/pack",
			"/home/alice/.local/share/swi-prolog/pack",
			"/home/alice/lib/swipl/pack",
		}, prologPackDirs([]string{"/root", "/home/alice", "/home/alice/"}, false))
	})
	t.Run("windows profiles", func(t *testing.T) {
		assert.Equal(t, []string{
			"/usr/lib/swi-prolog/pack",
			"/usr/local/share/swi-prolog/pack",
			"/usr/share/swi-prolog/pack",
			`C:\Users\alice\AppData\Local\swi-prolog\pack`,
			`C:\Users\alice\AppData\Roaming\SWI-Prolog\pack`,
		}, prologPackDirs([]string{`C:\Users\alice`, `C:\Users\alice\`}, true))
	})
	t.Run("no homes", func(t *testing.T) {
		assert.Equal(t, []string{
			"/usr/lib/swi-prolog/pack",
			"/usr/local/share/swi-prolog/pack",
			"/usr/share/swi-prolog/pack",
		}, prologPackDirs(nil, false))
	})
}

// regexPackPl is the pack.pl `pack_install(regex)` writes, read from a Fedora 44 host.
const regexPackPl = `name(regex).
title('Regular expressions').

version('0.3.3').
download('https://github.com/mndrix/regex/archive/v0.3.3.zip').

author('Michael Hendricks','michael@ndrix.org').
packager('Michael Hendricks','michael@ndrix.org').
maintainer('Michael Hendricks','michael@ndrix.org').
home('https://github.com/mndrix/regex').
`

func TestScanPrologPackDirs_globalPackDirs(t *testing.T) {
	fs := afero.NewMemMapFs()
	afs := &afero.Afero{Fs: fs}
	// SWI-Prolog's common_app_data pack directory, where a root
	// pack_install puts packs, with the Downloads archive cache beside them
	require.NoError(t, afs.WriteFile("/usr/local/share/swi-prolog/pack/regex/pack.pl", []byte(regexPackPl), 0o644))
	require.NoError(t, afs.WriteFile("/usr/local/share/swi-prolog/pack/Downloads/regex-0.3.3.zip", []byte("PK"), 0o644))
	require.NoError(t, afs.WriteFile("/usr/share/swi-prolog/pack/func/pack.pl", []byte("name(func).\nversion('0.4.2').\n"), 0o644))
	require.NoError(t, afs.WriteFile("/usr/lib/swi-prolog/pack/list_util/pack.pl", []byte("name(list_util).\nversion('0.13.0').\n"), 0o644))

	packs, dirs := scanPrologPackDirs(afs, defaultPrologPackDirs)

	got := map[string]string{}
	for _, p := range packs {
		got[p.Name] = p.Version + " " + p.FilePath
	}
	assert.Equal(t, map[string]string{
		"regex":     "0.3.3 /usr/local/share/swi-prolog/pack/regex/pack.pl",
		"func":      "0.4.2 /usr/share/swi-prolog/pack/func/pack.pl",
		"list_util": "0.13.0 /usr/lib/swi-prolog/pack/list_util/pack.pl",
	}, got)
	assert.ElementsMatch(t, []string{
		"/usr/local/share/swi-prolog/pack",
		"/usr/share/swi-prolog/pack",
		"/usr/lib/swi-prolog/pack",
	}, dirs)
}

func TestScanPrologPackDirs_missingAndEmptyDirs(t *testing.T) {
	fs := afero.NewMemMapFs()
	afs := &afero.Afero{Fs: fs}
	// a pack directory holding only the download cache has no packs and is
	// not reported as an evidence file
	require.NoError(t, afs.WriteFile("/usr/local/share/swi-prolog/pack/Downloads/regex-0.3.3.zip", []byte("PK"), 0o644))

	packs, dirs := scanPrologPackDirs(afs, defaultPrologPackDirs)
	assert.Empty(t, packs)
	assert.Empty(t, dirs)
}

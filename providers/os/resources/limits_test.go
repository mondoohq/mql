// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/internal/elftest"
)

// Entry sub-resources are reachable through their singular accessor with no
// arguments. The runtime then builds the resource with `file` unset, so id()
// runs against a nil *mqlFile. It must report that, not dereference it.
func TestLimitsEntryID(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		id, err := (&mqlLimitsEntry{}).id()
		require.Error(t, err)
		assert.Empty(t, id)
		assert.Contains(t, err.Error(), "missing file")
	})

	t.Run("with file", func(t *testing.T) {
		f := &mqlFile{}
		f.Path.Data = "/etc/security/limits.conf"
		f.Path.State = plugin.StateIsSet

		e := &mqlLimitsEntry{}
		e.File.Data = f
		e.File.State = plugin.StateIsSet
		e.LineNumber.Data = 42
		e.LineNumber.State = plugin.StateIsSet

		id, err := e.id()
		require.NoError(t, err)
		assert.Equal(t, "/etc/security/limits.conf:42", id)
	})
}

func limitsTestFiles(paths ...string) []*mqlFile {
	files := make([]*mqlFile, len(paths))
	for i, p := range paths {
		f := &mqlFile{}
		f.Path.Data = p
		f.Path.State = plugin.StateIsSet
		files[i] = f
	}
	return files
}

func limitsTestPaths(files []*mqlFile) []string {
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path.Data
	}
	return paths
}

// pam_limits reads limits.d files sorted by file name with strcmp, across
// /etc/security/limits.d and the vendor directory (read_limits_dir in
// pam_limits.c).
func TestSortLimitsDropIns(t *testing.T) {
	t.Run("Debian 13 directory order", func(t *testing.T) {
		// the order files.find returned them on Debian 13
		files := limitsTestFiles(
			"/etc/security/limits.d/60-mqltest.conf",
			"/etc/security/limits.d/10-coredump-debian.conf",
		)
		sortLimitsDropIns(files)
		assert.Equal(t, []string{
			"/etc/security/limits.d/10-coredump-debian.conf",
			"/etc/security/limits.d/60-mqltest.conf",
		}, limitsTestPaths(files))
	})

	t.Run("merged across /etc and /usr/etc by file name", func(t *testing.T) {
		files := limitsTestFiles(
			"/etc/security/limits.d/90-local.conf",
			"/etc/security/limits.d/10-site.conf",
			"/usr/etc/security/limits.d/50-vendor.conf",
		)
		sortLimitsDropIns(files)
		assert.Equal(t, []string{
			"/etc/security/limits.d/10-site.conf",
			"/usr/etc/security/limits.d/50-vendor.conf",
			"/etc/security/limits.d/90-local.conf",
		}, limitsTestPaths(files))
	})

	t.Run("byte order, not natural order", func(t *testing.T) {
		files := limitsTestFiles(
			"/etc/security/limits.d/a.conf",
			"/etc/security/limits.d/9-x.conf",
			"/etc/security/limits.d/Z.conf",
			"/etc/security/limits.d/10-x.conf",
		)
		sortLimitsDropIns(files)
		assert.Equal(t, []string{
			"/etc/security/limits.d/10-x.conf",
			"/etc/security/limits.d/9-x.conf",
			"/etc/security/limits.d/Z.conf",
			"/etc/security/limits.d/a.conf",
		}, limitsTestPaths(files))
	})
}

func TestIsLimitsDropIn(t *testing.T) {
	assert.True(t, isLimitsDropIn("60-mqltest.conf"))
	assert.False(t, isLimitsDropIn("mqltest.notconf"))
	assert.False(t, isLimitsDropIn(".hidden.conf"))
	assert.False(t, isLimitsDropIn("60-mqltest.conf.dpkg-old"))
}

// limitsVendorRuntime is a system whose libpam was built with the vendor
// directories in rodata, holding files.
func limitsVendorRuntime(t *testing.T, libpamPath string, rodata []string, files map[string]string) *plugin.Runtime {
	t.Helper()
	mem := afero.NewMemMapFs()
	lib := elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Rodata: rodata})
	writeMemFSFile(t, mem, libpamPath, lib)
	for p, content := range files {
		writeMemFSFile(t, mem, p, []byte(content))
	}
	return memFSRuntimeOn(t, mem, &inventory.Platform{Name: "alpine", Family: []string{"linux", "unix"}})
}

func limitsFilePaths(t *testing.T, rt *plugin.Runtime) []string {
	t.Helper()
	res, err := CreateResource(rt, "limits", map[string]*llx.RawData{})
	require.NoError(t, err)
	files := res.(*mqlLimits).GetFiles()
	require.NoError(t, files.Error)
	paths := make([]string, 0, len(files.Data))
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	return paths
}

func TestLimitsFilesVendorDir(t *testing.T) {
	t.Run("Alpine 3.25 reads /usr/share/pam/security", func(t *testing.T) {
		// Measured: Alpine 3.25, linux-pam 1.7.3-r0 ships only
		// /usr/share/pam/security/limits.conf; `su -l` applies the stack
		// limit of the vendor drop-in 70-mqlvendor.conf, 2026-12-05
		rt := limitsVendorRuntime(t, "/usr/lib/libpam.so.0",
			[]string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/share/pam/pam.d/%s"},
			map[string]string{
				"/usr/share/pam/security/limits.conf":                "# /etc/security/limits.conf\n",
				"/usr/share/pam/security/limits.d/70-mqlvendor.conf": "mqlt_ash soft stack 4321\n",
				"/etc/security/limits.d/60-mqltest.conf":             "mqlt_ash hard core 0\n",
				"/usr/share/pam/security/limits.d/60-mqltest.conf":   "* hard core unlimited\n",
				"/usr/etc/security/limits.d/50-not-this-libpam.conf": "* hard nofile 1\n",
			})
		assert.Equal(t, []string{
			"/usr/share/pam/security/limits.conf",
			"/etc/security/limits.d/60-mqltest.conf",
			"/usr/share/pam/security/limits.d/70-mqlvendor.conf",
		}, limitsFilePaths(t, rt), "the /etc drop-in shadows the vendor one of the same name")
	})

	t.Run("an /etc limits.conf wins over the vendor one", func(t *testing.T) {
		// Synthetic: pam_limits falls back to the vendor limits.conf only
		// when /etc/security/limits.conf does not exist
		rt := limitsVendorRuntime(t, "/usr/lib/libpam.so.0",
			[]string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/share/pam/pam.d/%s"},
			map[string]string{
				"/etc/security/limits.conf":           "* hard core 0\n",
				"/usr/share/pam/security/limits.conf": "\n",
			})
		assert.Equal(t, []string{"/etc/security/limits.conf"}, limitsFilePaths(t, rt))
	})

	t.Run("SLES 16.1 reads /usr/etc/security", func(t *testing.T) {
		// Measured: SLES 16.1 ships /usr/etc/security/limits.conf and an
		// empty /usr/etc/security/limits.d, 2026-12-05
		rt := limitsVendorRuntime(t, "/usr/lib64/libpam.so.0",
			[]string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/etc/pam.d/%s"},
			map[string]string{
				"/usr/etc/security/limits.conf":           "# /etc/security/limits.conf\n",
				"/usr/etc/security/limits.d/50-site.conf": "* hard core 0\n",
				"/etc/security/limits.d/40-local.conf":    "* soft nofile 1024\n",
			})
		assert.Equal(t, []string{
			"/usr/etc/security/limits.conf",
			"/etc/security/limits.d/40-local.conf",
			"/usr/etc/security/limits.d/50-site.conf",
		}, limitsFilePaths(t, rt))
	})

	t.Run("a libpam without vendor directory reads /etc alone", func(t *testing.T) {
		// Measured: Ubuntu 26.10's libpam has no vendor directory. The
		// stray vendor file is synthetic.
		rt := limitsVendorRuntime(t, "/usr/lib/x86_64-linux-gnu/libpam.so.0",
			[]string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s"},
			map[string]string{
				"/etc/security/limits.conf":                      "* hard core 0\n",
				"/usr/share/pam/security/limits.d/10-stray.conf": "* hard core unlimited\n",
			})
		assert.Equal(t, []string{"/etc/security/limits.conf"}, limitsFilePaths(t, rt))
	})
}

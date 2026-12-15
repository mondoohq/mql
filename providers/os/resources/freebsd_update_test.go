// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestParseFreebsdUpdateWorkDir(t *testing.T) {
	t.Run("stock", func(t *testing.T) {
		// Measured: FreeBSD 14.3-RELEASE-p16 EC2 AMI, 2026-12-15, the stock
		// /etc/freebsd-update.conf, which leaves WorkDir commented out.
		raw, err := os.ReadFile("testdata/freebsd-update/freebsd-update.conf")
		require.NoError(t, err)
		assert.Equal(t, "", parseFreebsdUpdateWorkDir(string(raw)))
	})

	tests := map[string]struct {
		content string
		want    string
	}{
		// Synthetic: an uncommented WorkDir with a trailing comment and extra spacing.
		"set": {
			content: "Components world kernel\n\tWorkDir   /var/tmp/fbsdu   # local disk\n",
			want:    "/var/tmp/fbsdu",
		},
		// Synthetic: freebsd-update rejects a second WorkDir, so the first is kept.
		"first wins": {
			content: "WorkDir /a\nWorkDir /b\n",
			want:    "/a",
		},
		// Synthetic: option names are case-sensitive and need a value.
		"wrong case and no value": {
			content: "workdir /a\nWorkDir\n",
			want:    "",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseFreebsdUpdateWorkDir(tc.content))
		})
	}
}

func TestFreebsdUpdateInstallLink(t *testing.T) {
	// Measured: FreeBSD 14.3-RELEASE EC2, 2026-12-15, `echo / | sha256 -q`
	// and the link `freebsd-update fetch` left in /var/db/freebsd-update.
	assert.Equal(t, "f465c3739385890c221dff1a05e578c6cae0d0430e46996d319db7439f884336-install", freebsdUpdateInstallLink("/"))
}

// noLstatFs hides afero.Lstater, like a connection filesystem that cannot
// read a link without following it.
type noLstatFs struct{ afero.Fs }

func freebsdUpdatePending(t *testing.T, fs afero.Fs) *plugin.TValue[bool] {
	res, err := CreateResource(memFSRuntime(t, fs), "freebsd.update", nil)
	require.NoError(t, err)
	return res.(*mqlFreebsdUpdate).GetPendingInstall()
}

func TestFreebsdUpdatePendingInstall(t *testing.T) {
	link := "/var/db/freebsd-update/" + freebsdUpdateInstallLink("/")

	// Synthetic: the layout `freebsd-update fetch` leaves, measured on
	// FreeBSD 14.3-RELEASE-p16 (2026-12-15) as
	// f465c373...-install -> install.dZRLCI, rebuilt in a temp directory.
	osTree := func(t *testing.T, asLink bool) afero.Fs {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "etc"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "etc/freebsd-update.conf"), []byte("Components world kernel\n"), 0o644))
		wd := filepath.Join(dir, "var/db/freebsd-update")
		require.NoError(t, os.MkdirAll(filepath.Join(wd, "install.dZRLCI"), 0o700))
		if asLink {
			require.NoError(t, os.Symlink("install.dZRLCI", filepath.Join(dir, link)))
		} else {
			require.NoError(t, os.Mkdir(filepath.Join(dir, link), 0o700))
		}
		return afero.NewBasePathFs(afero.NewOsFs(), dir)
	}

	t.Run("install link", func(t *testing.T) {
		v := freebsdUpdatePending(t, osTree(t, true))
		require.NoError(t, v.Error)
		assert.True(t, v.Data)
	})

	t.Run("not a link", func(t *testing.T) {
		// Synthetic: freebsd-update tests -L, so a directory of that name is not pending.
		v := freebsdUpdatePending(t, osTree(t, false))
		require.NoError(t, v.Error)
		assert.False(t, v.Data)
	})

	t.Run("no install link", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, freebsdUpdateConfPath, []byte("Components world kernel\n"))
		require.NoError(t, mem.MkdirAll(freebsdUpdateDefaultWorkDir, 0o700))
		v := freebsdUpdatePending(t, mem)
		require.NoError(t, v.Error)
		assert.False(t, v.Data)
	})

	t.Run("without lstat the followed link counts", func(t *testing.T) {
		// Synthetic: Stat follows the link to its install.* directory.
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, freebsdUpdateConfPath, []byte("Components world kernel\n"))
		require.NoError(t, mem.MkdirAll(link, 0o700))
		v := freebsdUpdatePending(t, noLstatFs{mem})
		require.NoError(t, v.Error)
		assert.True(t, v.Data)
	})

	t.Run("no freebsd-update.conf", func(t *testing.T) {
		// Synthetic: a host that is not FreeBSD reads null, not false.
		v := freebsdUpdatePending(t, afero.NewMemMapFs())
		require.NoError(t, v.Error)
		assert.True(t, v.IsNull())
	})
}

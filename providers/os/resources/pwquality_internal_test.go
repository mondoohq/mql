// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsPwqualityModule(t *testing.T) {
	assert.True(t, isPwqualityModule("pam_pwquality.so"))
	assert.True(t, isPwqualityModule("/usr/lib64/security/pam_pwquality.so"))
	assert.True(t, isPwqualityModule("/lib/x86_64-linux-gnu/security/pam_pwquality.so"))
	assert.False(t, isPwqualityModule("pam_unix.so"))
	assert.False(t, isPwqualityModule("pam_cracklib.so"))
	assert.False(t, isPwqualityModule("pam_pwquality.so.bak"))
}

// fakeInfo is a FileInfo with a given mode, as the command-based file systems
// report it.
type fakeInfo struct{ mode os.FileMode }

func (f fakeInfo) Name() string       { return "x" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() os.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return nil }

func TestIsRegularTarget(t *testing.T) {
	assert.True(t, isRegularTarget(fakeInfo{0o644}))
	// SSH with sudo: stat -L of a symlink to a file, with the symlink bit added
	assert.True(t, isRegularTarget(fakeInfo{0o644 | fs.ModeSymlink}))
	assert.False(t, isRegularTarget(fakeInfo{0o755 | fs.ModeDir}))
	assert.False(t, isRegularTarget(fakeInfo{0o755 | fs.ModeDir | fs.ModeSymlink}))
	assert.False(t, isRegularTarget(fakeInfo{0o644 | fs.ModeNamedPipe}))
}

func TestRegularFileExists(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/etc/security/pwquality.conf", []byte("minlen = 14\n"), 0o644))
	require.NoError(t, mem.MkdirAll("/etc/security/pwquality.conf.d/dir.conf", 0o755))

	ok, err := regularFileExists(mem, "/etc/security/pwquality.conf")
	require.NoError(t, err)
	assert.True(t, ok)

	ok, err = regularFileExists(mem, "/usr/lib/security/pwquality.conf")
	require.NoError(t, err)
	assert.False(t, ok, "a missing file")

	ok, err = regularFileExists(mem, "/etc/security/pwquality.conf.d/dir.conf")
	require.NoError(t, err)
	assert.False(t, ok, "a directory named like a drop-in is not read")
}

// pwquality.settings reported libpwquality's defaults (minlen 8, enforcing
// true) on hosts without libpwquality, so `pwquality.settings.minlen >= 8`
// passed where nothing checks a password.
func TestPwqualityAbsent(t *testing.T) {
	notInstalled := pwqualityPackage{known: true}

	// Measured: Solaris 11.4 SRU 86, 2026-12-05: no pwquality.conf, no
	// pam_pwquality line, `pkg list '*pwquality*'` finds nothing.
	assert.True(t, pwqualityAbsent(0, 0, notInstalled))

	// Synthetic: the package is installed without a configuration file; its
	// defaults apply.
	assert.False(t, pwqualityAbsent(0, 0, pwqualityPackage{known: true, installed: true, version: "1.4.5"}))
	// Synthetic: a configuration file exists.
	assert.False(t, pwqualityAbsent(1, 0, notInstalled))
	// Synthetic: a PAM service loads pam_pwquality, so the library is there
	// whatever the package database says.
	assert.False(t, pwqualityAbsent(0, 1, notInstalled))
	// Synthetic: packages cannot be listed (a minimal image): not known to be
	// absent.
	assert.False(t, pwqualityAbsent(0, 0, pwqualityPackage{}))
}

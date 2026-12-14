// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/faillock"
)

func TestIsFaillockModule(t *testing.T) {
	assert.True(t, isFaillockModule("pam_faillock.so"))
	assert.True(t, isFaillockModule("/usr/lib64/security/pam_faillock.so"))
	assert.False(t, isFaillockModule("pam_faildelay.so"))
	assert.False(t, isFaillockModule("pam_tally2.so"))
	assert.False(t, isFaillockModule("pam_faillock.so.bak"))
}

// suseBuild is what pam_faillock.so of a build with a vendor directory holds.
// Measured: opensuse/tumbleweed (pam-1.7.4-1.1), 2026-12-07.
var suseBuild = faillock.Build{Dir: "/run/faillock", VendorFile: "/usr/etc/security/faillock.conf"}

func TestReadFaillockBuild(t *testing.T) {
	// Measured: debian:12 arm64 installs the module in the multiarch
	// directory, 2026-12-07; the bytes are its faillock strings.
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/usr/lib/aarch64-linux-gnu/security/pam_faillock.so",
		[]byte("\x00/etc/security/faillock.conf\x00/var/run/faillock\x00pam_faillock uid=%u \x00"), 0o644))
	b, err := readFaillockBuild(mem)
	require.NoError(t, err)
	assert.Equal(t, faillock.Build{Dir: "/var/run/faillock"}, b)

	// Synthetic: without a module the documented paths apply.
	b, err = readFaillockBuild(afero.NewMemMapFs())
	require.NoError(t, err)
	assert.Equal(t, faillock.Build{Dir: faillock.DefaultDir, VendorFile: faillock.VendorFile}, b)
}

func TestFaillockDefaultFile(t *testing.T) {
	// Measured: opensuse/tumbleweed ships only the vendor file, 2026-12-07.
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/usr/etc/security/faillock.conf", []byte("# deny = 3\n"), 0o644))
	p, err := faillockDefaultFile(mem, suseBuild)
	require.NoError(t, err)
	assert.Equal(t, "/usr/etc/security/faillock.conf", p)

	// Synthetic: a module built without a vendor directory never reads it.
	p, err = faillockDefaultFile(mem, faillock.Build{Dir: "/var/run/faillock"})
	require.NoError(t, err)
	assert.Equal(t, faillock.DefaultFile, p)

	// Synthetic: the /etc file hides the vendor one.
	require.NoError(t, afero.WriteFile(mem, "/etc/security/faillock.conf", []byte("deny = 5\n"), 0o644))
	p, err = faillockDefaultFile(mem, suseBuild)
	require.NoError(t, err)
	assert.Equal(t, faillock.DefaultFile, p)

	// Synthetic: neither exists; the /etc path is reported, absent.
	p, err = faillockDefaultFile(afero.NewMemMapFs(), suseBuild)
	require.NoError(t, err)
	assert.Equal(t, faillock.DefaultFile, p)
}

func TestReadFaillockConfig(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/etc/security/faillock.conf", []byte("deny = 5\nunlock_time = 900\n"), 0o644))
	require.NoError(t, mem.MkdirAll("/etc/security/dir.conf", 0o755))

	// Synthetic: values of the file over the defaults, with the build's tally
	// directory.
	c, err := readFaillockConfig(mem, "/etc/security/faillock.conf", "/run/faillock")
	require.NoError(t, err)
	assert.True(t, c.exists)
	assert.Equal(t, int64(5), c.settings.Deny)
	assert.Equal(t, int64(900), c.settings.UnlockTime)
	assert.Equal(t, int64(faillock.DefaultFailInterval), c.settings.FailInterval)
	assert.Equal(t, "/run/faillock", c.settings.Dir)

	// Synthetic: a conf= file that does not exist leaves the defaults.
	c, err = readFaillockConfig(mem, "/etc/security/missing.conf", "")
	require.NoError(t, err)
	assert.False(t, c.exists)
	assert.Equal(t, int64(faillock.DefaultDeny), c.settings.Deny)
	assert.Equal(t, faillock.DefaultDir, c.settings.Dir)

	// Synthetic: a directory is not a configuration file.
	c, err = readFaillockConfig(mem, "/etc/security/dir.conf", "")
	require.NoError(t, err)
	assert.False(t, c.exists)
}

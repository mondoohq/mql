// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/resources/internal/elftest"
)

func TestLoginDefsDropInMode(t *testing.T) {
	suse := &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}
	leap := &inventory.Platform{Name: "opensuse-leap", Family: []string{"suse", "linux", "unix", "os"}}
	ubuntu := &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}}
	rhel := &inventory.Platform{Name: "redhat", Family: []string{"redhat", "linux", "unix", "os"}}

	assert.Equal(t, loginDefsVendorAndEtcDropIns, loginDefsDropInMode(suse, "/etc/login.defs", true))
	assert.Equal(t, loginDefsVendorAndEtcDropIns, loginDefsDropInMode(leap, "/usr/etc/login.defs", true), "Leap 16 ships login.defs in /usr/etc")
	assert.Equal(t, loginDefsNoDropIns, loginDefsDropInMode(suse, "/etc/login.defs", false), "SLES 12 useradd has no libeconf")
	assert.Equal(t, loginDefsNoDropIns, loginDefsDropInMode(ubuntu, "/etc/login.defs", false), "Debian's useradd reads login.defs alone")
	assert.Equal(t, loginDefsNoDropIns, loginDefsDropInMode(rhel, "/etc/login.defs", false), "RHEL 7 to 9 useradd has no libeconf")
	// RHEL 10, CentOS Stream 10, AlmaLinux 10 and Fedora 44: useradd links
	// libeconf and applies /etc/login.defs.d, but not /usr/etc/login.defs.d
	// even when /usr/etc/login.defs exists
	assert.Equal(t, loginDefsEtcDropIns, loginDefsDropInMode(rhel, "/etc/login.defs", true))
	assert.Equal(t, loginDefsNoDropIns, loginDefsDropInMode(suse, "/srv/chroot/etc/login.defs", true), "a file passed by path is read alone")
	assert.Equal(t, loginDefsNoDropIns, loginDefsDropInMode(rhel, "/srv/chroot/etc/login.defs", true), "a file passed by path is read alone")
	assert.Equal(t, loginDefsNoDropIns, loginDefsDropInMode(nil, "/etc/login.defs", false))
}

func TestLoginDefsParamsDropIns(t *testing.T) {
	sles := &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}
	plain := elftest.Build(t, "libc.so.6")
	econf := elftest.Build(t, "libeconf.so.0", "libc.so.6")

	passMaxDays := func(t *testing.T, mem afero.Fs) any {
		t.Helper()
		raw, err := CreateResource(memFSRuntimeOn(t, mem, sles), "logindefs", map[string]*llx.RawData{})
		require.NoError(t, err)
		params := raw.(*mqlLogindefs).GetParams()
		require.NoError(t, params.Error)
		return params.Data["PASS_MAX_DAYS"]
	}

	t.Run("SLES 12 useradd without libeconf", func(t *testing.T) {
		// Measured: SLES 12 SP5, from the issue report, and the
		// registry.suse.com/suse/sles12sp5 image (shadow 4.2.1): useradd
		// links no libeconf and a new user gets PASS_MAX_DAYS 99999 despite
		// the drop-in
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", plain)
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("PASS_MAX_DAYS\t99999\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/50-test.defs", []byte("PASS_MAX_DAYS 90\n"))
		assert.Equal(t, "99999", passMaxDays(t, mem))
	})

	t.Run("SLES 15 useradd with libeconf", func(t *testing.T) {
		// Measured: registry.suse.com/bci/bci-base:15.5 (shadow 4.8.1):
		// useradd links libeconf.so.0 and a new user gets PASS_MAX_DAYS 90
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", econf)
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("PASS_MAX_DAYS\t99999\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/50-test.defs", []byte("PASS_MAX_DAYS 90\n"))
		assert.Equal(t, "90", passMaxDays(t, mem))
	})

	t.Run("SUSE without useradd", func(t *testing.T) {
		// Synthetic: nothing to probe, so the drop-ins still apply
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("PASS_MAX_DAYS\t99999\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/50-test.defs", []byte("PASS_MAX_DAYS 90\n"))
		assert.Equal(t, "90", passMaxDays(t, mem))
	})

	t.Run("SUSE release decides without useradd", func(t *testing.T) {
		for _, tc := range []struct {
			name, version, want string
		}{
			// Synthetic: SLES 12 SP5 ships shadow 4.2.1 without libeconf
			// (measured on registry.suse.com/suse/sles12sp5); this image has
			// no useradd to probe.
			{"sles", "12.5", "99999"},
			{"sled", "12.5", "99999"},
			{"opensuse-leap", "42.3", "99999"},
			{"opensuse", "13.2", "99999"},
			{"sles", "15.5", "90"},
			{"opensuse-leap", "15.6", "90"},
			{"sles", "16.0", "90"},
			{"opensuse-tumbleweed", "20261201", "90"},
			{"sles", "", "90"},
		} {
			t.Run(tc.name+" "+tc.version, func(t *testing.T) {
				mem := afero.NewMemMapFs()
				writeMemFSFile(t, mem, "/etc/login.defs", []byte("PASS_MAX_DAYS\t99999\n"))
				writeMemFSFile(t, mem, "/etc/login.defs.d/50-test.defs", []byte("PASS_MAX_DAYS 90\n"))
				platform := &inventory.Platform{Name: tc.name, Version: tc.version, Family: []string{"suse", "linux", "unix", "os"}}
				raw, err := CreateResource(memFSRuntimeOn(t, mem, platform), "logindefs", map[string]*llx.RawData{})
				require.NoError(t, err)
				params := raw.(*mqlLogindefs).GetParams()
				require.NoError(t, params.Error)
				assert.Equal(t, tc.want, params.Data["PASS_MAX_DAYS"])
			})
		}
	})

	t.Run("vendor drop-ins only", func(t *testing.T) {
		// Synthetic: no /etc/login.defs.d, so the probe must look at the
		// vendor drop-in directory to decide
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", econf)
		writeMemFSFile(t, mem, "/usr/etc/login.defs", []byte("PASS_MAX_DAYS\t99999\n"))
		writeMemFSFile(t, mem, "/usr/etc/login.defs.d/50-vendor.defs", []byte("PASS_MAX_DAYS 60\n"))
		assert.Equal(t, "60", passMaxDays(t, mem))
	})

	t.Run("vendor drop-ins without libeconf", func(t *testing.T) {
		// Synthetic: useradd without libeconf ignores the vendor drop-ins too
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", plain)
		writeMemFSFile(t, mem, "/usr/etc/login.defs", []byte("PASS_MAX_DAYS\t99999\n"))
		writeMemFSFile(t, mem, "/usr/etc/login.defs.d/50-vendor.defs", []byte("PASS_MAX_DAYS 60\n"))
		assert.Equal(t, "99999", passMaxDays(t, mem))
	})
}

func TestLoginDefsParamsMissingFile(t *testing.T) {
	debian := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	sles := &inventory.Platform{Name: "sles", Version: "16.0", Family: []string{"suse", "linux", "unix", "os"}}
	econf := elftest.Build(t, "libeconf.so.0", "libc.so.6")

	params := func(t *testing.T, mem afero.Fs, platform *inventory.Platform, args map[string]*llx.RawData) (map[string]any, error) {
		t.Helper()
		// NewResource runs init, which turns a path argument into the file.
		raw, err := NewResource(memFSRuntimeOn(t, mem, platform), "logindefs", args)
		require.NoError(t, err)
		p := raw.(*mqlLogindefs).GetParams()
		return p.Data, p.Error
	}

	t.Run("no login.defs, v13 behavior", func(t *testing.T) {
		// Synthetic: a Debian container with /etc/login.defs removed and no
		// vendor file or drop-ins.
		withStructuredErrors(t, false)
		data, err := params(t, afero.NewMemMapFs(), debian, map[string]*llx.RawData{})
		require.Error(t, err)
		assert.Equal(t, "logindefs file /etc/login.defs does not exist", err.Error())
		assert.False(t, errors.Is(err, llx.ErrNotFound))
		assert.Nil(t, data)
	})

	t.Run("no login.defs, structured errors", func(t *testing.T) {
		// Synthetic: as above, under structured errors.
		withStructuredErrors(t, true)
		data, err := params(t, afero.NewMemMapFs(), debian, map[string]*llx.RawData{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "logindefs file /etc/login.defs does not exist")
		assert.True(t, errors.Is(err, llx.ErrNotFound), "a missing login.defs is NotFound")
		assert.Nil(t, data)
	})

	t.Run("path that does not exist", func(t *testing.T) {
		// Synthetic: the query from the issue; drop-ins never apply to a
		// file passed by path.
		withStructuredErrors(t, true)
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/login.defs.d/50-test.defs", []byte("PASS_MAX_DAYS 90\n"))
		_, err := params(t, mem, sles, map[string]*llx.RawData{"path": llx.StringData("/etc/login.defs.missing")})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "logindefs file /etc/login.defs.missing does not exist")
		assert.True(t, errors.Is(err, llx.ErrNotFound))
	})

	t.Run("SUSE vendor login.defs only", func(t *testing.T) {
		// Measured: registry.suse.com/bci/bci-base:16.0 (login_defs 4.17.2,
		// 2026-12-04) has no /etc/login.defs, /usr/etc/login.defs from the
		// package, an empty /etc/login.defs.d, and a useradd linking
		// libeconf.so.0. That is a configured host, not a missing file.
		withStructuredErrors(t, true)
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", econf)
		writeMemFSFile(t, mem, "/usr/etc/login.defs", []byte("UMASK\t\t022\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nENCRYPT_METHOD SHA512\n"))
		require.NoError(t, mem.MkdirAll("/etc/login.defs.d", 0o755))
		data, err := params(t, mem, sles, map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{
			"UMASK":          "022",
			"PASS_MAX_DAYS":  "99999",
			"PASS_MIN_DAYS":  "0",
			"PASS_WARN_AGE":  "7",
			"ENCRYPT_METHOD": "SHA512",
		}, data)
	})

	t.Run("SUSE drop-ins without a main file", func(t *testing.T) {
		// Synthetic: neither login.defs exists, but useradd links libeconf,
		// which applies the drop-ins on their own.
		withStructuredErrors(t, true)
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", econf)
		writeMemFSFile(t, mem, "/etc/login.defs.d/50-test.defs", []byte("PASS_MAX_DAYS 90\n"))
		data, err := params(t, mem, sles, map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"PASS_MAX_DAYS": "90"}, data)
	})

	t.Run("empty login.defs", func(t *testing.T) {
		// Synthetic: a login.defs that exists and sets nothing is an empty
		// configuration.
		withStructuredErrors(t, true)
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/login.defs", []byte{})
		data, err := params(t, mem, debian, map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{}, data)
	})
}

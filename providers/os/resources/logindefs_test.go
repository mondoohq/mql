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

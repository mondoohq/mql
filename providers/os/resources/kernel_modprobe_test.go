// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/utils/syncx"
)

// Platform names and versions as the os detector reports them. SUSE's kmod
// reads /usr/lib/modprobe.d from kmod 28 (SLE 15 SP3) on; the releases
// before ship kmod 25 or older without that patch.
func TestSuseKmodReleaseFromPlatform(t *testing.T) {
	unpatched := []struct{ name, version string }{
		// Measured: SLES 12 SP5 kmod-25-3.4.1, from the issue report
		{"sles", "12.5"},
		// Measured: openSUSE Leap 15.2 container, kmod-25-lp152.8.3.1, 2026-12-04
		{"opensuse-leap", "15.2"},
		// Synthetic: SLE 15 GA and SP1 (kmod 25), Leap 42 (SLE 12 based),
		// SLE Micro 5.0 (SLE 15 SP2 based); no target showed these.
		{"sles", "15"},
		{"sles", "15.1"},
		{"opensuse", "42.3"},
		{"opensuse", "13.2"},
		{"suse-microos", "5.0"},
	}
	for _, pf := range unpatched {
		assert.Equal(t, kmodReleaseSuseUnpatched, suseKmodReleaseFromPlatform(pf.name, pf.version), pf)
	}

	patched := []struct{ name, version string }{
		// Measured: SLES 15 SP6 BCI container, kmod-29-150600.13.3.1, 2026-12-04
		{"sles", "15.6"},
		// Measured: Tumbleweed container, kmod-34.4-1.1, 2026-12-04
		{"opensuse-tumbleweed", "20261201"},
		// Measured: openSUSE Leap 16.0 container, kmod-34.2-160000.3.2, 2026-12-04
		{"opensuse-leap", "16.0"},
		// Synthetic: SLES 15 SP3, SLES 16, SLE Micro 5.1, SL Micro 6.1;
		// no target showed these.
		{"sles", "15.3"},
		{"sles", "16.0"},
		{"suse-microos", "5.1"},
		{"suse-microos", "6.1"},
		// Synthetic: an unparseable version is unknown, not unpatched.
		{"sles", ""},
		{"sles", "unknown"},
	}
	for _, pf := range patched {
		assert.Equal(t, 0, suseKmodReleaseFromPlatform(pf.name, pf.version), pf)
	}
}

// SUSE kmod 25 (/lib a real directory) reads neither /usr/lib/modprobe.d nor
// /usr/local/lib/modprobe.d.
func TestSelectModprobeConfigFiles_SuseKmod25SkipsUsrLib(t *testing.T) {
	selectFor := func(onDisk map[string][]string) []string {
		dirs := modprobeSearchPathsFor(25, false, true)
		listings := make([][]string, len(dirs))
		for i, dir := range dirs {
			listings[i] = onDisk[dir]
		}
		return selectConfDFiles(dirs, listings)
	}

	// Measured: SLES 12 SP5 kmod-25-3.4.1, from the issue report.
	// `blacklist examplemod` only in /usr/lib/modprobe.d/example.conf;
	// modprobe -c doesn't list it.
	assert.Empty(t, selectFor(map[string][]string{
		"/usr/lib/modprobe.d": {"example.conf"},
	}))

	// Measured: openSUSE Leap 15.2 container, kmod-25-lp152.8.3.1,
	// 2026-12-04. modprobe -c lists only "blacklist exampleetc".
	assert.Equal(t, []string{"/etc/modprobe.d/example-etc.conf"}, selectFor(map[string][]string{
		"/etc/modprobe.d":           {"example-etc.conf"},
		"/usr/local/lib/modprobe.d": {"example-local.conf"},
		"/usr/lib/modprobe.d":       {"example.conf"},
	}))
}

// A module compiled into the running kernel is always active: modprobe
// reports it as loaded without running an install command, and a blacklist
// does not apply to it. So installBypass and disabled are false for it, and
// a "squashfs must not load" check fails where squashfs is built in.
func TestKernelModuleBuiltInIsNeverDisabled(t *testing.T) {
	fixturePath, err := filepath.Abs("testdata/kernel_ubuntu2704_builtin.toml")
	require.NoError(t, err)
	newRuntime := func(t *testing.T, running bool) *plugin.Runtime {
		conn, err := mock.New(0, &inventory.Asset{
			Platform: &inventory.Platform{Name: "ubuntu", Version: "27.04", Family: []string{"debian", "linux", "unix", "os"}},
		}, mock.WithPath(fixturePath))
		require.NoError(t, err)
		var c shared.Connection = conn
		if !running {
			c = &noCommandConnection{Connection: conn}
		}
		return &plugin.Runtime{Connection: c, Resources: &syncx.Map[plugin.Resource]{}}
	}

	type state struct {
		builtIn, onDisk, blacklisted, installBypass, disabled bool
	}
	get := func(t *testing.T, runtime *plugin.Runtime, name string) state {
		raw, err := NewResource(runtime, "kernel.module", map[string]*llx.RawData{"name": llx.StringData(name)})
		require.NoError(t, err)
		m := raw.(*mqlKernelModule)
		blacklisted := m.GetBlacklisted()
		require.NoError(t, blacklisted.Error)
		installBypass := m.GetInstallBypass()
		require.NoError(t, installBypass.Error)
		disabled := m.GetDisabled()
		require.NoError(t, disabled.Error)
		res := state{blacklisted: blacklisted.Data, installBypass: installBypass.Data, disabled: disabled.Data}
		if runtime.Connection.(shared.Connection).Capabilities().Has(shared.Capability_RunCommand) {
			builtIn := m.GetBuiltIn()
			require.NoError(t, builtIn.Error)
			onDisk := m.GetOnDisk()
			require.NoError(t, onDisk.Error)
			res.builtIn, res.onDisk = builtIn.Data, onDisk.Data
		}
		return res
	}

	t.Run("running system", func(t *testing.T) {
		runtime := newRuntime(t, true)
		// Measured: `install squashfs exec /bin/false` has no effect
		assert.Equal(t, state{builtIn: true}, get(t, runtime, "squashfs"))
		// Measured: the install rule and blacklist keep cramfs off
		assert.Equal(t, state{onDisk: true, blacklisted: true, installBypass: true, disabled: true}, get(t, runtime, "cramfs"))
		// Synthetic: the blacklist is still reported, but vfat stays active
		assert.Equal(t, state{builtIn: true, blacklisted: true}, get(t, runtime, "vfat"))
		assert.Equal(t, state{onDisk: true, blacklisted: true, disabled: true}, get(t, runtime, "hfs"))
		// Measured: no rule for a compiled-in module
		assert.Equal(t, state{builtIn: true}, get(t, runtime, "ext4"))
	})

	// Synthetic: an image has no running kernel, so the configuration
	// answers as before.
	t.Run("image without a running kernel", func(t *testing.T) {
		runtime := newRuntime(t, false)
		assert.Equal(t, state{installBypass: true, disabled: true}, get(t, runtime, "squashfs"))
		assert.Equal(t, state{blacklisted: true, disabled: true}, get(t, runtime, "vfat"))
	})
}

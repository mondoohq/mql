// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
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

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/kernel"
)

// On RHEL 9, a scan that is not root gets "permission denied on key
// 'fs.protected_hardlinks'" from sysctl -a. The parameter exists, so it is
// active, and its value is a refusal rather than a null that a `value !=`
// check passes on.
func TestLiveParameter(t *testing.T) {
	state := &kernelSysctls{
		live:       map[string]string{"kernel.randomize_va_space": "2"},
		denied:     map[string]bool{"fs.protected_hardlinks": true},
		observable: true,
		exists: func(name string) bool {
			return name == "net.ipv6.conf.all.stable_secret"
		},
	}

	active, value := liveParameter(state, "kernel.randomize_va_space")
	assert.Equal(t, true, active.Value)
	assert.Equal(t, "2", value.Value)
	assert.NoError(t, value.Error)

	active, value = liveParameter(state, "fs.protected_hardlinks")
	assert.Equal(t, true, active.Value)
	assert.Nil(t, value.Value)
	require.Error(t, value.Error)
	assert.True(t, errors.Is(value.Error, llx.ErrForbidden))

	// exists, but sysctl read no value and reported no refusal
	active, value = liveParameter(state, "net.ipv6.conf.all.stable_secret")
	assert.Equal(t, true, active.Value)
	assert.Nil(t, value.Value)
	assert.NoError(t, value.Error)

	active, value = liveParameter(state, "kernel.g01_absent_param")
	assert.Equal(t, false, active.Value)
	assert.Nil(t, value.Value)
	assert.NoError(t, value.Error)
}

// Measured: AIX 7.3 TL4 as a non-root user, 2026-12-05: vmo cannot be run,
// so vmo.maxfree is unknown. Before, it read as active false, a tunable that
// does not exist.
func TestLiveParameterAixDeniedCommand(t *testing.T) {
	state := &kernelSysctls{
		live:           map[string]string{"no.tcp_keepidle": "14400"},
		deniedCommands: map[string]bool{"vmo": true},
		observable:     true,
	}

	t.Run("v13 behavior", func(t *testing.T) {
		withStructuredErrors(t, false)
		active, value := liveParameter(state, "vmo.maxfree")
		assert.Equal(t, false, active.Value)
		assert.NoError(t, value.Error)
	})

	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		active, value := liveParameter(state, "vmo.maxfree")
		assert.True(t, errors.Is(active.Error, llx.ErrForbidden))
		assert.True(t, errors.Is(value.Error, llx.ErrForbidden))

		active, value = liveParameter(state, "no.tcp_keepidle")
		assert.Equal(t, true, active.Value)
		assert.Equal(t, "14400", value.Value)

		// Synthetic: a tunable of a command that ran but has no such name
		active, value = liveParameter(state, "no.g01_absent")
		assert.Equal(t, false, active.Value)
		assert.NoError(t, value.Error)
	})
}

// Measured: AIX 7.1, 7.2 and 7.3, 2026-12-05: /etc/tunables is mode 0700
// root:system, so a non-root scan can't stat /etc/tunables/nextboot.
func TestAixNextbootFiles(t *testing.T) {
	fs := afero.NewMemMapFs()
	writeMemFSFile(t, fs, kernel.AixNextbootFile, []byte("no:\n\ttcp_keepidle = \"7201\"\n"))

	files, err := aixNextbootFiles(fs)
	require.NoError(t, err)
	assert.Equal(t, []string{kernel.AixNextbootFile}, files)

	files, err = aixNextbootFiles(afero.NewMemMapFs())
	require.NoError(t, err)
	assert.Empty(t, files, "absent")

	denied := &denyFs{Fs: fs, deny: "/etc/tunables"}
	t.Run("v13 behavior", func(t *testing.T) {
		withStructuredErrors(t, false)
		files, err := aixNextbootFiles(denied)
		require.NoError(t, err)
		assert.Empty(t, files)
	})
	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		_, err := aixNextbootFiles(denied)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "got %v", err)
	})
}

func TestDeniedCommandsGap(t *testing.T) {
	withStructuredErrors(t, true)
	assert.NoError(t, deniedCommandsGap(nil))
	gaps, ok := llx.CoverageGapsOf(deniedCommandsGap(map[string]bool{"vmo": true, "ioo": true}))
	require.True(t, ok)
	require.Len(t, gaps, 1)
	assert.True(t, errors.Is(gaps[0], llx.ErrForbidden))
	assert.Contains(t, gaps[0].Error(), "ioo.*, vmo.*")

	withStructuredErrors(t, false)
	assert.NoError(t, deniedCommandsGap(map[string]bool{"vmo": true}))
}

// Measured: kernel-default 6.4.0-150600.23.103.1.x86_64 (the SLE 15 SP6
// kernel) and suse-module-tools 15.6.14-150600.3.17.1 on openSUSE Leap 15.6,
// 2026-12-04.
// The issue report lists the same keys on SLES 12 SP5, 15 SP4 to SP7 and 16.0.
const (
	sles15KernelRelease    = "6.4.0-150600.23.103-default"
	sles15KernelSysctlConf = `# Generated file - do not edit.
# Disable the hung task timer by default. (bnc#552820)
kernel.hung_task_timeout_secs = 0

# Increase defaults for IPC (bnc#146656)
kernel.msgmax = 65536
kernel.msgmnb = 65536
# Increase defaults for IPC (bnc#146656) (64-bit, 4k pages)
kernel.shmmax = 0xffffffffffffffff
# SHMALL = SHMMAX/PAGE_SIZE*(SHMMNI/16)
kernel.shmall = 0x0fffffffffffff00
# The desktop workload is sensitive to latency, so start writeout earlier
# (bnc#552883)
vm.dirty_ratio=20
`
)

var (
	slesPlatform   = &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}
	ubuntuPlatform = &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}}
)

// sles15SysctlFS is a SLES 15 host with the per-kernel sysctl file and a
// sysctl.d file that sets one of its keys again.
func sles15SysctlFS(t *testing.T) afero.Fs {
	fs := afero.NewMemMapFs()
	writeMemFSFile(t, fs, "/usr/lib/systemd/systemd-sysctl", nil)
	writeMemFSFile(t, fs, "/usr/lib/systemd/system/boot-sysctl.service", []byte("[Unit]\n"))
	writeMemFSFile(t, fs, "/boot/sysctl.conf-"+sles15KernelRelease, []byte(sles15KernelSysctlConf))
	// Synthetic: an administrator's override; no target showed this.
	writeMemFSFile(t, fs, "/etc/sysctl.d/90-shm.conf", []byte("kernel.shmmax = 68719476736\n"))
	return fs
}

func TestReadSysctlConfigSusePerKernelFile(t *testing.T) {
	bootFile := "/boot/sysctl.conf-" + sles15KernelRelease

	runtime := memFSRuntimeOn(t, sles15SysctlFS(t), slesPlatform)
	config, err := readSysctlConfig(runtime, runtime.Connection.(shared.Connection), sles15KernelRelease)
	require.NoError(t, err)

	settings, effective := config.Lookup("kernel.msgmax")
	require.Len(t, settings, 1)
	assert.Equal(t, bootFile, settings[0].File)
	assert.Equal(t, 0, effective)
	assert.Equal(t, "65536", settings[effective].Value)

	// the key from the issue report
	settings, effective = config.Lookup("vm.dirty_ratio")
	require.Len(t, settings, 1)
	assert.Equal(t, bootFile, settings[0].File)
	assert.Equal(t, "20", settings[effective].Value)

	// sysctl.d is applied after the per-kernel file and overrides it
	settings, effective = config.Lookup("kernel.shmmax")
	require.Len(t, settings, 2)
	assert.Equal(t, bootFile, settings[0].File)
	assert.Equal(t, "/etc/sysctl.d/90-shm.conf", settings[1].File)
	assert.Equal(t, 1, effective)
	assert.Equal(t, "68719476736", settings[effective].Value)

	// no running kernel release: the file is not read
	config, err = readSysctlConfig(runtime, runtime.Connection.(shared.Connection), "")
	require.NoError(t, err)
	settings, effective = config.Lookup("kernel.msgmax")
	assert.Empty(t, settings)
	assert.Equal(t, -1, effective)

	// another platform with the same files never reads it
	runtime = memFSRuntimeOn(t, sles15SysctlFS(t), ubuntuPlatform)
	config, err = readSysctlConfig(runtime, runtime.Connection.(shared.Connection), sles15KernelRelease)
	require.NoError(t, err)
	settings, _ = config.Lookup("kernel.msgmax")
	assert.Empty(t, settings)
	settings, _ = config.Lookup("kernel.shmmax")
	require.Len(t, settings, 1)
	assert.Equal(t, "/etc/sysctl.d/90-shm.conf", settings[0].File)
}

func TestSysctlKernelRelease(t *testing.T) {
	conn := func(fs afero.Fs, platform *inventory.Platform) shared.Connection {
		return memFSRuntimeOn(t, fs, platform).Connection.(shared.Connection)
	}
	running := map[string]string{"kernel.osrelease": "6.4.0-150600.23.92-default"}

	// A running kernel decides, even when an image would pick another one.
	assert.Equal(t, "6.4.0-150600.23.92-default", sysctlKernelRelease(conn(sles15SysctlFS(t), slesPlatform), running, true))

	// No running kernel, one candidate: the kernel the image boots.
	assert.Equal(t, sles15KernelRelease, sysctlKernelRelease(conn(sles15SysctlFS(t), slesPlatform), map[string]string{}, false))

	// Synthetic: no running kernel and two installed kernels; no telling
	// which one boots.
	fs := sles15SysctlFS(t)
	writeMemFSFile(t, fs, "/boot/sysctl.conf-6.4.0-150600.23.92-default", []byte(sles15KernelSysctlConf))
	assert.Equal(t, "", sysctlKernelRelease(conn(fs, slesPlatform), map[string]string{}, false))

	assert.Equal(t, "", sysctlKernelRelease(conn(sles15SysctlFS(t), ubuntuPlatform), running, true))
	assert.Equal(t, "", sysctlKernelRelease(conn(sles15SysctlFS(t), ubuntuPlatform), map[string]string{}, false))
}

// sysctlLinkedFs serves symlink targets from a table over a memory filesystem.
type sysctlLinkedFs struct {
	afero.Fs
	fakeLinks
}

var alpinePlatform = &inventory.Platform{Name: "alpine", Family: []string{"linux", "unix", "os"}}

// alpineOpenRCSysctlFS is the sysctl configuration of the Alpine 3.21 and
// 3.24 audit hosts, with Alpine's OpenRC sysctl script.
func alpineOpenRCSysctlFS(t *testing.T) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	script, err := afero.ReadFile(afero.NewOsFs(), "kernel/testdata/alpine_openrc_sysctl.initd")
	require.NoError(t, err)
	// Measured: Alpine 3.21 and 3.24, 2026-12-05
	writeMemFSFile(t, fs, "/etc/init.d/sysctl", script)
	writeMemFSFile(t, fs, "/sbin/sysctl", nil)
	writeMemFSFile(t, fs, "/usr/lib/sysctl.d/99-g01.conf", []byte("vm.dirty_ratio = 30\n"))
	writeMemFSFile(t, fs, "/usr/local/lib/sysctl.d/50-g01.conf", []byte("vm.swappiness = 13\n"))
	writeMemFSFile(t, fs, "/etc/sysctl.d/10-g01.conf", []byte("vm.dirty_ratio = 25\nkernel.kptr_restrict = 1\n"))
	writeMemFSFile(t, fs, "/etc/sysctl.d/30-g01glob.conf", []byte("-net.ipv4.g01_does_not_exist = 1\nnet.ipv4.conf.*.rp_filter = 2\nvm.dirty_background_ratio = 7\n"))
	writeMemFSFile(t, fs, "/etc/sysctl.conf", []byte("kernel.dmesg_restrict = 0\n"))
	writeMemFSFile(t, fs, "/run/sysctl.d/50-g01.conf", []byte("kernel.dmesg_restrict = 1\n"))
	return fs
}

func configuredValue(t *testing.T, config interface {
	Lookup(string) ([]kernel.SysctlAssignment, int)
}, name string) (string, bool) {
	t.Helper()
	settings, i := config.Lookup(name)
	if i < 0 {
		return "", false
	}
	return settings[i].Value, true
}

func TestReadSysctlConfigAlpineOpenRC(t *testing.T) {
	// Measured: Alpine 3.21, /sbin/sysctl -> /bin/busybox. After `rc-service
	// sysctl restart`: vm.dirty_ratio 25, kernel.dmesg_restrict 1, eth0
	// rp_filter 1 (BusyBox rejected the glob).
	fs := &sysctlLinkedFs{Fs: alpineOpenRCSysctlFS(t), fakeLinks: fakeLinks{"/sbin/sysctl": "/bin/busybox"}}
	runtime := memFSRuntimeOn(t, fs, alpinePlatform)
	config, err := readSysctlConfig(runtime, runtime.Connection.(shared.Connection), "")
	require.NoError(t, err)
	v, _ := configuredValue(t, config, "vm.dirty_ratio")
	assert.Equal(t, "25", v)
	v, _ = configuredValue(t, config, "kernel.dmesg_restrict")
	assert.Equal(t, "1", v)
	_, ok := configuredValue(t, config, "net.ipv4.conf.eth0.rp_filter")
	assert.False(t, ok)
	_, ok = configuredValue(t, config, "net.ipv4.g01_does_not_exist")
	assert.False(t, ok)
	_, ok = configuredValue(t, config, "vm.swappiness")
	assert.False(t, ok)

	// Measured: Alpine 3.24, procps-ng's /sbin/sysctl. Same order, and the
	// glob set eth0 rp_filter to 2.
	runtime = memFSRuntimeOn(t, &sysctlLinkedFs{Fs: alpineOpenRCSysctlFS(t), fakeLinks: fakeLinks{}}, alpinePlatform)
	config, err = readSysctlConfig(runtime, runtime.Connection.(shared.Connection), "")
	require.NoError(t, err)
	v, _ = configuredValue(t, config, "vm.dirty_ratio")
	assert.Equal(t, "25", v)
	v, _ = configuredValue(t, config, "net.ipv4.conf.eth0.rp_filter")
	assert.Equal(t, "2", v)

	// Synthetic: the same files with systemd-sysctl present keep systemd's
	// order, where /usr/lib/sysctl.d/99-g01.conf sorts last; no target showed this.
	sd := alpineOpenRCSysctlFS(t)
	writeMemFSFile(t, sd, "/usr/lib/systemd/systemd-sysctl", nil)
	runtime = memFSRuntimeOn(t, sd, ubuntuPlatform)
	config, err = readSysctlConfig(runtime, runtime.Connection.(shared.Connection), "")
	require.NoError(t, err)
	v, _ = configuredValue(t, config, "vm.dirty_ratio")
	assert.Equal(t, "30", v)
}

// Measured: SLES 16.1 (6.12.0-160100.9-default, procps 4.0.5), `sysctl -a`
// as a non-root user, 2026-12-05. stderr named these keys "permission denied
// on key", among them kernel.usermodehelper.bset and vm.mmap_rnd_bits; stdout
// held the readable ones such as kernel.randomize_va_space.
func TestSysctlNames(t *testing.T) {
	config := kernel.NewSysctlConfig()
	// Synthetic: a configured glob that matches only denied keys, and one
	// configured key the kernel does not have; no target showed this.
	require.NoError(t, config.Parse(strings.NewReader(
		"kernel.usermodehelper.* = 0\nkernel.g01_absent = 1\n"), "/etc/sysctl.d/90-g01.conf"))
	state := &kernelSysctls{
		live: map[string]string{"kernel.randomize_va_space": "2"},
		denied: map[string]bool{
			"kernel.usermodehelper.bset":        true,
			"kernel.usermodehelper.inheritable": true,
			"vm.mmap_rnd_bits":                  true,
		},
		observable: true,
		config:     config,
	}

	t.Run("v13 behavior leaves denied keys out", func(t *testing.T) {
		assert.Equal(t, []string{
			"kernel.g01_absent",
			"kernel.randomize_va_space",
			"kernel.usermodehelper.*",
		}, sysctlNames(state, false))
	})

	t.Run("structured errors lists denied keys", func(t *testing.T) {
		assert.Equal(t, []string{
			"kernel.g01_absent",
			"kernel.randomize_va_space",
			"kernel.usermodehelper.bset",
			"kernel.usermodehelper.inheritable",
			"vm.mmap_rnd_bits",
		}, sysctlNames(state, true))
	})
}

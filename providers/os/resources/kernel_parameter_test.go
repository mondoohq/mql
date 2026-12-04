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
	"go.mondoo.com/mql/providers/os/connection/shared"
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

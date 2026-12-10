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
	"go.mondoo.com/mql/providers/os/resources/services"
)

// Measured: Ubuntu 24.04.5 LTS (systemd 255.4-1ubuntu8.18), unit files read
// with cat from /usr/lib/systemd/system, 2026-12-08 (containerd.service is
// the docker.io stack's; dbus.service from dbus 1.14.10-4ubuntu4.1). Abridged:
// license comments, resource limits and other settings are left out; every
// Exec line is copied verbatim, in its section.
const (
	measuredContainerdService = `[Unit]
Description=containerd container runtime
Documentation=https://containerd.io
After=network.target dbus.service

[Service]
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/bin/containerd

Type=notify
Delegate=yes
KillMode=process
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`
	measuredDbusService = `[Unit]
Description=D-Bus System Message Bus
Documentation=man:dbus-daemon(1)
Requires=dbus.socket
# Do not stop on shutdown
DefaultDependencies=no
Wants=sysinit.target
After=sysinit.target basic.target

[Service]
Type=notify
NotifyAccess=main
ExecStart=@/usr/bin/dbus-daemon @dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only
ExecReload=/usr/bin/dbus-send --print-reply --system --type=method_call --dest=org.freedesktop.DBus / org.freedesktop.DBus.ReloadConfig
OOMScoreAdjust=-900
`
	measuredGettyTemplate = `[Unit]
Description=Getty on %I

[Service]
ExecStart=-/sbin/agetty -o '-p -- \\u' --noclear - $TERM
Type=idle
Restart=always
`
	measuredDockerServiceExec = `[Service]
Type=notify
ExecStart=/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock
ExecReload=/bin/kill -s HUP $MAINPID
`
)

// systemdUnitExecFilePaths returns the paths of execFiles for a unit as the
// unit manager of the filesystem reads it.
func systemdUnitExecFilePaths(t *testing.T, mfs afero.Fs, name string) ([]string, error) {
	t.Helper()
	unit, err := (&services.SystemdFSUnitManager{Fs: mfs}).Get(name)
	require.NoError(t, err)
	return systemdExecFilePaths(t, mfs, unit)
}

func systemdExecFilePaths(t *testing.T, mfs afero.Fs, unit *services.SystemdUnit) ([]string, error) {
	t.Helper()
	runtime := memFSRuntimeOn(t, mfs, &inventory.Platform{Name: "ubuntu", Version: "24.04", Family: []string{"debian", "linux", "unix", "os"}})
	raw, err := createSystemdUnitResource(runtime, unit)
	require.NoError(t, err)
	files := raw.(*mqlSystemdUnit).GetExecFiles()
	if files.Error != nil {
		return nil, files.Error
	}
	paths := []string{}
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	return paths, nil
}

func TestSystemdExecFiles(t *testing.T) {
	mfs := afero.NewMemMapFs()
	for _, p := range []string{"/usr/bin/true", "/usr/sbin/sshd", "/usr/bin/env", "/usr/bin/python3", "/opt/tools/helper"} {
		writeMemFSFile(t, mfs, p, []byte("x"))
		require.NoError(t, mfs.Chmod(p, 0o755))
	}
	files := func(t *testing.T, contents ...string) []string {
		t.Helper()
		var paths []string
		for i, c := range contents {
			p := "/units/" + t.Name() + "/" + string(rune('a'+i)) + ".conf"
			writeMemFSFile(t, mfs, p, []byte(c))
			paths = append(paths, p)
		}
		got, err := systemdExecFiles(mfs, paths[0], paths[1:])
		require.NoError(t, err)
		return got
	}

	t.Run("unit files", func(t *testing.T) {
		assert.Equal(t, []string{"/sbin/modprobe", "/usr/bin/containerd"}, files(t, measuredContainerdService))
		assert.Equal(t, []string{"/usr/bin/dbus-daemon", "/usr/bin/dbus-send"}, files(t, measuredDbusService))
		assert.Equal(t, []string{"/usr/bin/dockerd", "/bin/kill"}, files(t, measuredDockerServiceExec))
		assert.Equal(t, []string{"/sbin/agetty"}, files(t, measuredGettyTemplate))
	})

	t.Run("drop-in resets ExecStart", func(t *testing.T) {
		// Synthetic
		unit := "[Service]\nExecStartPre=-/usr/bin/a\nExecStart=+/usr/sbin/b --x\n"
		dropIn := "[Service]\nExecStart=\nExecStart=/usr/sbin/c\n"
		assert.Equal(t, []string{"/usr/bin/a", "/usr/sbin/c"}, files(t, unit, dropIn))
	})

	t.Run("every Exec setting, each file once", func(t *testing.T) {
		// Synthetic
		unit := "[Service]\n" +
			"ExecStopPost=/usr/bin/z\n" +
			"ExecStart=/usr/bin/s\n" +
			"ExecCondition=/usr/bin/c\n" +
			"ExecStartPre=/usr/bin/pre\n" +
			"ExecStartPost=/usr/bin/post\n" +
			"ExecReload=/usr/bin/s --reload\n" +
			"ExecStop=/usr/bin/stop\n"
		assert.Equal(t, []string{"/usr/bin/c", "/usr/bin/pre", "/usr/bin/s", "/usr/bin/post", "/usr/bin/stop", "/usr/bin/z"}, files(t, unit))
	})

	t.Run("bare names, relative paths, variables and specifiers", func(t *testing.T) {
		// Synthetic
		unit := "[Unit]\nExecStart=/usr/bin/unit-section\n" +
			"[Service]\n" +
			"ExecStart=true\n" +
			"ExecStartPre=sshd \\\n  -t\n" +
			"ExecStartPost=missing\n" +
			"ExecStop=bin/relative\n" +
			"ExecStopPost=${DIR}/stop\n" +
			"ExecReload=/usr/lib/%N/reload\n" +
			"[Install]\nWantedBy=multi-user.target\n"
		assert.Equal(t, []string{"/usr/sbin/sshd", "/usr/bin/true"}, files(t, unit))
	})

	t.Run("wrappers and interpreters", func(t *testing.T) {
		// Synthetic: the program and what it runs
		unit := "[Service]\n" +
			"ExecStartPre=/bin/sh -c '/opt/app/prepare.sh && /opt/app/migrate'\n" +
			"ExecStart=/usr/bin/env python3 /opt/app/main.py\n" +
			"ExecReload=/bin/bash /opt/app/reload.sh\n" +
			"ExecStop=/usr/bin/flock /run/app.lock /opt/app/stop\n"
		assert.Equal(t, []string{
			"/bin/sh", "/opt/app/prepare.sh", "/opt/app/migrate",
			"/usr/bin/env", "/usr/bin/python3", "/opt/app/main.py",
			"/bin/bash", "/opt/app/reload.sh",
			"/usr/bin/flock", "/opt/app/stop",
		}, files(t, unit))
	})

	t.Run("a shell command line systemd expands a variable in", func(t *testing.T) {
		// Synthetic: systemd replaces $OPTS before the shell sees the line,
		// so the line the shell runs is not the one in the file
		assert.Equal(t, []string{"/bin/sh"}, files(t, "[Service]\nExecStart=/bin/sh -c '/opt/x $OPTS'\n"))
		// $$ is a literal $ for the shell, which then expands it itself
		assert.Equal(t, []string{"/bin/sh", "/opt/x"}, files(t, "[Service]\nExecStart=/bin/sh -c '/opt/x $$OPTS; $$CMD'\n"))
	})

	t.Run("ExecSearchPath", func(t *testing.T) {
		// Synthetic
		assert.Equal(t, []string{"/opt/tools/helper"}, files(t, "[Service]\nExecSearchPath=/opt/tools\nExecStart=helper\nExecStartPre=true\n"))
	})

	t.Run("socket unit", func(t *testing.T) {
		// Synthetic
		assert.Equal(t, []string{"/usr/bin/prep", "/usr/bin/stop"},
			files(t, "[Socket]\nListenStream=/run/x.sock\nExecStartPre=/usr/bin/prep\nExecStopPre=/usr/bin/stop\n"))
	})

	t.Run("target starts nothing", func(t *testing.T) {
		// Synthetic
		assert.Empty(t, files(t, "[Unit]\nDescription=Multi-User System\nRequires=basic.target\n"))
	})

	t.Run("search directory the scan may not read", func(t *testing.T) {
		// Synthetic
		writeMemFSFile(t, mfs, "/units/denied.service", []byte("[Service]\nExecStart=sshd -D\n"))
		denied := &unstatableFs{Fs: mfs, denied: map[string]bool{"/usr/sbin/sshd": true}}
		_, err := systemdExecFiles(denied, "/units/denied.service", nil)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})
}

func TestSystemdUnitExecFiles(t *testing.T) {
	mfs := afero.NewMemMapFs()
	writeMemFSFile(t, mfs, "/usr/lib/systemd/system/containerd.service", []byte(measuredContainerdService))
	// Synthetic: an administrator's override replacing the command
	writeMemFSFile(t, mfs, "/etc/systemd/system/containerd.service.d/override.conf",
		[]byte("[Service]\nExecStart=\nExecStart=/opt/containerd/bin/containerd --log-level debug\n"))
	writeMemFSFile(t, mfs, "/usr/lib/systemd/system/getty@.service", []byte(measuredGettyTemplate))
	writeMemFSFile(t, mfs, "/etc/systemd/system/getty@.service.d/autologin.conf",
		[]byte("[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %I $TERM\nExecStartPre=/usr/local/bin/banner\n"))

	t.Run("unit file and drop-in", func(t *testing.T) {
		got, err := systemdUnitExecFilePaths(t, mfs, "containerd.service")
		require.NoError(t, err)
		assert.Equal(t, []string{"/sbin/modprobe", "/opt/containerd/bin/containerd"}, got)
	})

	t.Run("instance with the template and drop-ins systemd reports", func(t *testing.T) {
		// Synthetic: the record systemctl show gives for an instance
		got, err := systemdExecFilePaths(t, mfs, &services.SystemdUnit{
			Name: "getty@tty1.service", Installed: true, LoadState: "loaded",
			FragmentPath: "/usr/lib/systemd/system/getty@.service",
			DropInPaths:  []string{"/etc/systemd/system/getty@.service.d/autologin.conf"},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"/usr/local/bin/banner", "/sbin/agetty"}, got)
	})

	t.Run("masked", func(t *testing.T) {
		got, err := systemdExecFilePaths(t, mfs, &services.SystemdUnit{
			Name: "containerd.service", Installed: true, LoadState: "masked",
			FragmentPath: "/dev/null",
		})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("not installed", func(t *testing.T) {
		got, err := systemdExecFilePaths(t, mfs, &services.SystemdUnit{Name: "nope.service"})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("unit file the scan may not read", func(t *testing.T) {
		denied := &unlistableFs{Fs: mfs, denied: map[string]bool{"/usr/lib/systemd/system/containerd.service": true}}
		_, err := systemdExecFilePaths(t, denied, &services.SystemdUnit{
			Name: "containerd.service", Installed: true, LoadState: "loaded",
			FragmentPath: "/usr/lib/systemd/system/containerd.service",
		})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("drop-in the scan may not read", func(t *testing.T) {
		denied := &unlistableFs{Fs: mfs, denied: map[string]bool{"/etc/systemd/system/containerd.service.d/override.conf": true}}
		_, err := systemdExecFilePaths(t, denied, &services.SystemdUnit{
			Name: "containerd.service", Installed: true, LoadState: "loaded",
			FragmentPath: "/usr/lib/systemd/system/containerd.service",
			DropInPaths:  []string{"/etc/systemd/system/containerd.service.d/override.conf"},
		})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("drop-in directory the scan may not list", func(t *testing.T) {
		// Synthetic: the override may replace the command, so the unit
		// file's own is not reported as the answer
		denied := &unlistableFs{Fs: mfs, denied: map[string]bool{"/etc/systemd/system/containerd.service.d": true}}
		_, err := systemdUnitExecFilePaths(t, denied, "containerd.service")
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("unit file that cannot be parsed", func(t *testing.T) {
		writeMemFSFile(t, mfs, "/etc/systemd/system/broken.service", []byte("[Service\nExecStart=/opt/x\n"))
		_, err := systemdExecFilePaths(t, mfs, &services.SystemdUnit{
			Name: "broken.service", Installed: true, LoadState: "loaded",
			FragmentPath: "/etc/systemd/system/broken.service",
		})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrMalformedData))
	})
}

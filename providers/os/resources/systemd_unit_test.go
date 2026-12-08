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

func TestSystemdCommandPrograms(t *testing.T) {
	tests := []struct {
		value string
		want  []string
	}{
		// Measured: lines from the unit files above
		{"-/sbin/modprobe overlay", []string{"/sbin/modprobe"}},
		{"@/usr/bin/dbus-daemon @dbus-daemon --system", []string{"/usr/bin/dbus-daemon"}},
		{`-/sbin/agetty -o '-p -- \\u' --noclear - $TERM`, []string{"/sbin/agetty"}},

		// Synthetic: every prefix systemd.service(5) lists
		{"+/usr/sbin/b --x", []string{"/usr/sbin/b"}},
		{"!/usr/sbin/b", []string{"/usr/sbin/b"}},
		{"!!/usr/sbin/b", []string{"/usr/sbin/b"}},
		{":/usr/sbin/b", []string{"/usr/sbin/b"}},
		{"-+/usr/sbin/b", []string{"/usr/sbin/b"}},
		{"|echo hi", nil},
		{"-|/usr/bin/x", nil},
		{"/usr/bin/a x ; /usr/bin/b y", []string{"/usr/bin/a", "/usr/bin/b"}},
		{`"/opt/my app/x" y`, []string{"/opt/my app/x"}},
		{`"-/opt/x"`, []string{"-/opt/x"}},
		{`'/opt/x`, nil},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, systemdCommandPrograms(tt.value), tt.value)
	}
}

func TestSystemdExecPrograms(t *testing.T) {
	lookup := execLookup("/usr/bin/true", "/usr/sbin/sshd")

	t.Run("measured units", func(t *testing.T) {
		got, err := systemdExecPrograms(lookup, measuredContainerdService)
		require.NoError(t, err)
		assert.Equal(t, []string{"/sbin/modprobe", "/usr/bin/containerd"}, got)

		got, err = systemdExecPrograms(lookup, measuredDbusService)
		require.NoError(t, err)
		assert.Equal(t, []string{"/usr/bin/dbus-daemon", "/usr/bin/dbus-send"}, got)

		got, err = systemdExecPrograms(lookup, measuredDockerServiceExec)
		require.NoError(t, err)
		assert.Equal(t, []string{"/usr/bin/dockerd", "/bin/kill"}, got)
	})

	t.Run("drop-in resets ExecStart", func(t *testing.T) {
		// Synthetic
		unit := "[Service]\nExecStartPre=-/usr/bin/a\nExecStart=+/usr/sbin/b --x\n"
		dropIn := "[Service]\nExecStart=\nExecStart=/usr/sbin/c\n"
		got, err := systemdExecPrograms(lookup, unit, dropIn)
		require.NoError(t, err)
		assert.Equal(t, []string{"/usr/bin/a", "/usr/sbin/c"}, got)
	})

	t.Run("every Exec setting, each program once", func(t *testing.T) {
		// Synthetic
		unit := "[Service]\n" +
			"ExecStopPost=/usr/bin/z\n" +
			"ExecStart=/usr/bin/s\n" +
			"ExecCondition=/usr/bin/c\n" +
			"ExecStartPre=/usr/bin/pre\n" +
			"ExecStartPost=/usr/bin/post\n" +
			"ExecReload=/usr/bin/s --reload\n" +
			"ExecStop=/usr/bin/stop\n"
		got, err := systemdExecPrograms(lookup, unit)
		require.NoError(t, err)
		assert.Equal(t, []string{"/usr/bin/c", "/usr/bin/pre", "/usr/bin/s", "/usr/bin/post", "/usr/bin/stop", "/usr/bin/z"}, got)
	})

	t.Run("sections, names and continuation", func(t *testing.T) {
		// Synthetic
		unit := "[Unit]\nExecStart=/usr/bin/unit-section\n" +
			"[Service]\n" +
			"# ExecStart=/usr/bin/commented\n" +
			"ExecStart=true\n" +
			"ExecStartPre=sshd \\\n  -t\n" +
			"ExecStartPost=missing\n" +
			"ExecStop=bin/relative\n" +
			"ExecStopPost=${DIR}/stop\n" +
			"ExecReload=/usr/lib/%N/reload\n" +
			"[Install]\nWantedBy=multi-user.target\n"
		got, err := systemdExecPrograms(lookup, unit)
		require.NoError(t, err)
		assert.Equal(t, []string{"/usr/sbin/sshd", "/usr/bin/true"}, got)
	})

	t.Run("socket unit", func(t *testing.T) {
		// Synthetic
		got, err := systemdExecPrograms(lookup, "[Socket]\nListenStream=/run/x.sock\nExecStartPre=/usr/bin/prep\nExecStopPre=/usr/bin/stop\n")
		require.NoError(t, err)
		assert.Equal(t, []string{"/usr/bin/prep", "/usr/bin/stop"}, got)
	})

	t.Run("target starts nothing", func(t *testing.T) {
		// Synthetic
		got, err := systemdExecPrograms(lookup, "[Unit]\nDescription=Multi-User System\nRequires=basic.target\n")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("search directory the scan may not read", func(t *testing.T) {
		// Synthetic
		deny := func(p string) (bool, error) { return false, llx.Forbidden(errors.New("cannot look up " + p)) }
		_, err := systemdExecPrograms(deny, "[Service]\nExecStart=sshd -D\n")
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})
}

func TestSystemdTemplateOf(t *testing.T) {
	// Synthetic
	tpl, ok := systemdTemplateOf("getty@tty1.service")
	assert.True(t, ok)
	assert.Equal(t, "getty@.service", tpl)
	_, ok = systemdTemplateOf("getty@.service")
	assert.False(t, ok)
	_, ok = systemdTemplateOf("ssh.service")
	assert.False(t, ok)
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

func TestSystemdUnitExecFiles(t *testing.T) {
	mfs := afero.NewMemMapFs()
	writeMemFSFile(t, mfs, "/usr/lib/systemd/system/containerd.service", []byte(measuredContainerdService))
	// Synthetic: an administrator's override replacing the command
	writeMemFSFile(t, mfs, "/etc/systemd/system/containerd.service.d/override.conf",
		[]byte("[Service]\nExecStart=\nExecStart=/opt/containerd/bin/containerd --log-level debug\n"))
	writeMemFSFile(t, mfs, "/usr/lib/systemd/system/getty@.service", []byte(measuredGettyTemplate))
	// Synthetic: a drop-in for every instance of the template
	writeMemFSFile(t, mfs, "/etc/systemd/system/getty@.service.d/autologin.conf",
		[]byte("[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %I $TERM\nExecStartPre=/usr/local/bin/banner\n"))

	t.Run("unit file and drop-in", func(t *testing.T) {
		got, err := systemdExecFilePaths(t, mfs, &services.SystemdUnit{
			Name: "containerd.service", Installed: true, LoadState: "loaded",
			FragmentPath: "/usr/lib/systemd/system/containerd.service",
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"/sbin/modprobe", "/opt/containerd/bin/containerd"}, got)
	})

	t.Run("instance without a reported fragment reads its template", func(t *testing.T) {
		got, err := systemdExecFilePaths(t, mfs, &services.SystemdUnit{
			Name: "getty@tty1.service", Installed: true, LoadState: "loaded",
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
}

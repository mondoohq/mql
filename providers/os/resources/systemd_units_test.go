// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/mountedfs"
	"go.mondoo.com/mql/utils/syncx"
)

// newSystemdUnitsTestRuntime is a host where systemd is the running init, so
// lookups ask systemctl show for the one unit.
func newSystemdUnitsTestRuntime(t *testing.T, commands map[string]*mock.Command) *plugin.Runtime {
	t.Helper()

	if _, ok := commands["systemctl show --property=Version"]; !ok {
		commands["systemctl show --property=Version"] = &mock.Command{Stdout: "Version=249.11-0ubuntu3\n"}
	}
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "ubuntu",
			Version: "22.04",
			Family:  []string{"ubuntu", "linux"},
		},
	}, mock.WithData(&mock.TomlData{Commands: commands}))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

func TestInitSystemdTimerMissingResource(t *testing.T) {
	runtime := newSystemdUnitsTestRuntime(t, map[string]*mock.Command{
		"systemctl show --property=Id,LoadState,ActiveState,UnitFileState,Description missing.timer": {
			Stdout: strings.Join([]string{
				"Id=missing.timer",
				"Description=missing.timer",
				"LoadState=not-found",
				"ActiveState=inactive",
				"UnitFileState=",
				"",
			}, "\n"),
		},
	})

	for _, input := range []string{"missing", "missing.timer"} {
		t.Run(input, func(t *testing.T) {
			_, res, err := initSystemdTimer(runtime, map[string]*llx.RawData{"name": llx.StringData(input)})
			require.NoError(t, err)
			require.NotNil(t, res)

			timer := res.(*mqlSystemdTimer)
			assert.Equal(t, "missing", timer.Name.Data)
			assert.False(t, timer.Installed.Data)
			assert.False(t, timer.Enabled.Data)
			assert.False(t, timer.Running.Data)
		})
	}
}

func TestInitSystemdSocketMissingResource(t *testing.T) {
	runtime := newSystemdUnitsTestRuntime(t, map[string]*mock.Command{
		"systemctl show --property=Id,LoadState,ActiveState,UnitFileState,Description missing.socket": {
			Stdout: strings.Join([]string{
				"Id=missing.socket",
				"Description=missing.socket",
				"LoadState=not-found",
				"ActiveState=inactive",
				"UnitFileState=",
				"",
			}, "\n"),
		},
	})

	for _, input := range []string{"missing", "missing.socket"} {
		t.Run(input, func(t *testing.T) {
			_, res, err := initSystemdSocket(runtime, map[string]*llx.RawData{"name": llx.StringData(input)})
			require.NoError(t, err)
			require.NotNil(t, res)

			socket := res.(*mqlSystemdSocket)
			assert.Equal(t, "missing", socket.Name.Data)
			assert.False(t, socket.Installed.Data)
			assert.False(t, socket.Enabled.Data)
			assert.False(t, socket.Running.Data)
		})
	}
}

func TestSystemdTimerPersistentBooleanForms(t *testing.T) {
	// systemctl show emits "yes"/"no", but the filesystem path forwards the raw
	// unit-file value, which may be true/1/on. All truthy forms must report true.
	for _, v := range []string{"yes", "true", "1", "on"} {
		timer := &mqlSystemdTimer{}
		timer.fetched = true
		timer.props = map[string]string{"Persistent": v}
		got, err := timer.persistent()
		require.NoError(t, err)
		assert.True(t, got, "Persistent=%q should be true", v)
	}

	for _, v := range []string{"no", "false", "0", "off", ""} {
		timer := &mqlSystemdTimer{}
		timer.fetched = true
		timer.props = map[string]string{"Persistent": v}
		got, err := timer.persistent()
		require.NoError(t, err)
		assert.False(t, got, "Persistent=%q should be false", v)
	}
}

func TestSystemdSocketAcceptBooleanForms(t *testing.T) {
	for _, v := range []string{"yes", "true", "1", "on"} {
		socket := &mqlSystemdSocket{}
		socket.fetched = true
		socket.props = map[string]string{"Accept": v}
		got, err := socket.accept()
		require.NoError(t, err)
		assert.True(t, got, "Accept=%q should be true", v)
	}

	for _, v := range []string{"no", "false", "0", "off", ""} {
		socket := &mqlSystemdSocket{}
		socket.fetched = true
		socket.props = map[string]string{"Accept": v}
		got, err := socket.accept()
		require.NoError(t, err)
		assert.False(t, got, "Accept=%q should be false", v)
	}
}

// In a container built from a systemd distro, systemd is installed but not
// running, so systemctl show cannot answer and every systemd.socket() and
// systemd.timer() lookup read the whole unit tree off disk to find one unit:
// over a running-container connection that is one exec per directory and
// symlink, about 340 ms per lookup.
//
// Measured: debian:12 container with openssh-server, cron, nginx and systemd
// 252, where systemd is not PID 1. Expected states are what systemctl
// list-unit-files reports in that container
// (services/testdata/systemd-debian12-container.list-unit-files.txt).
func TestSystemdUnitLookupsListOnceWithoutRunningSystemd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("testdata needs Unix symlinks")
	}
	const notBooted = "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n"
	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "debian", Version: "12", Family: []string{"debian", "linux"}},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"systemctl show --property=Version": {Stderr: notBooted, ExitStatus: 1},
		},
	}))
	require.NoError(t, err)
	rec := &serviceRecordingConnection{Connection: mockConn}
	rt := &plugin.Runtime{
		Connection: &unitTreeConnection{
			serviceRecordingConnection: rec,
			fs:                         mountedfs.NewMountedFs("services/testdata/systemd-debian12-container"),
		},
		Resources: &syncx.Map[plugin.Resource]{},
	}

	socket := func(name string) *mqlSystemdSocket {
		_, res, err := initSystemdSocket(rt, map[string]*llx.RawData{"name": llx.StringData(name)})
		require.NoError(t, err)
		return res.(*mqlSystemdSocket)
	}
	timer := func(name string) *mqlSystemdTimer {
		_, res, err := initSystemdTimer(rt, map[string]*llx.RawData{"name": llx.StringData(name)})
		require.NoError(t, err)
		return res.(*mqlSystemdTimer)
	}

	ssh := socket("ssh")
	assert.True(t, ssh.Installed.Data)
	assert.False(t, ssh.Enabled.Data)
	assert.False(t, ssh.Running.Data)
	assert.Equal(t, "OpenBSD Secure Shell server socket", ssh.Description.Data)
	assert.True(t, socket("ssh.socket").Installed.Data, "the .socket suffix names the same unit")
	for _, name := range []string{"telnet", "rsh", "tftp"} {
		assert.False(t, socket(name).Installed.Data, name)
	}

	fstrim := timer("fstrim")
	assert.True(t, fstrim.Installed.Data)
	assert.True(t, fstrim.Enabled.Data)
	assert.Equal(t, "Discard unused blocks once a week", fstrim.Description.Data)
	assert.True(t, timer("apt-daily.timer").Enabled.Data, "the .timer suffix names the same unit")
	assert.False(t, timer("aidecheck").Installed.Data)
	assert.True(t, timer("aidecheck").GetActivatedUnit().IsNull())
	unit := fstrim.GetActivatedUnit()
	require.NoError(t, unit.Error)
	assert.Equal(t, "fstrim.service", unit.Data.Name.Data)
	assert.True(t, unit.Data.Installed.Data)

	listings := map[string]int{}
	for _, cmd := range rec.commands {
		switch {
		case strings.HasPrefix(cmd, "systemctl show --property=Id,"):
			listings["show"]++
		case strings.HasPrefix(cmd, "systemctl list-unit-files --type socket"):
			listings["sockets"]++
		case strings.HasPrefix(cmd, "systemctl list-unit-files --type timer"):
			listings["timers"]++
		}
	}
	assert.Equal(t, map[string]int{"sockets": 1, "timers": 1}, listings, rec.commands)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/mountedfs"
	"go.mondoo.com/mql/providers/os/resources/services"
	"go.mondoo.com/mql/utils/syncx"
)

// windowsServiceConnection answers every command with the Get-Service output
// in stdout, or fails it with err.
type windowsServiceConnection struct {
	*mock.Connection
	stdout []byte
	err    error

	mu       sync.Mutex
	commands int
}

func (c *windowsServiceConnection) RunCommand(command string) (*shared.Command, error) {
	c.mu.Lock()
	c.commands++
	c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	return &shared.Command{
		Command: command,
		Stdout:  bytes.NewBuffer(append([]byte(nil), c.stdout...)),
		Stderr:  &bytes.Buffer{},
	}, nil
}

func newWindowsServiceRuntime(t *testing.T, stdout []byte, err error) (*plugin.Runtime, *windowsServiceConnection) {
	t.Helper()
	mockConn, mockErr := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "windows",
			Version: "10.0.17763",
			Family:  []string{"windows"},
		},
	}, mock.WithData(&mock.TomlData{}))
	require.NoError(t, mockErr)

	conn := &windowsServiceConnection{Connection: mockConn, stdout: stdout, err: err}
	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}, conn
}

func lookupService(t *testing.T, runtime *plugin.Runtime, name string) *mqlService {
	t.Helper()
	_, res, err := initService(runtime, map[string]*llx.RawData{
		"name": llx.StringData(name),
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	return res.(*mqlService)
}

func TestInitServiceWindowsListsOnce(t *testing.T) {
	stdout, err := os.ReadFile("services/testdata/windows2019.json")
	require.NoError(t, err)
	runtime, conn := newWindowsServiceRuntime(t, stdout, nil)

	cryptSvc := lookupService(t, runtime, "CryptSvc")
	assert.Equal(t, "CryptSvc", cryptSvc.Name.Data)
	assert.True(t, cryptSvc.Installed.Data)
	assert.True(t, cryptSvc.Running.Data)
	assert.True(t, cryptSvc.Enabled.Data)
	assert.Equal(t, "windows", cryptSvc.Type.Data)

	policyAgent := lookupService(t, runtime, "PolicyAgent")
	assert.True(t, policyAgent.Installed.Data)
	assert.False(t, policyAgent.Running.Data)
	assert.True(t, policyAgent.Enabled.Data)
	assert.Contains(t, policyAgent.Description.Data, "IPsec")

	phoneSvc := lookupService(t, runtime, "PhoneSvc.service")
	assert.Equal(t, "PhoneSvc", phoneSvc.Name.Data)
	assert.False(t, phoneSvc.Enabled.Data)

	for _, name := range []string{"nginx", "sshd"} {
		missing := lookupService(t, runtime, name)
		assert.Equal(t, name, missing.Name.Data)
		assert.False(t, missing.Installed.Data)
		assert.False(t, missing.Running.Data)
		assert.False(t, missing.Enabled.Data)
		assert.True(t, missing.Description.IsNull())
	}

	assert.Same(t, cryptSvc, lookupService(t, runtime, "CryptSvc"))
	assert.Equal(t, 1, conn.commands)
}

// Windows service names are case-insensitive: `Get-Service winrm` and
// `sc.exe query winrm` both find the WinRM service. A case-sensitive lookup
// reported a running service as not installed, so a check like
// `service('remoteregistry').running == false` passed whatever the service did.
// Measured: windows2019.json is Get-Service output from Windows Server 2019.
func TestInitServiceWindowsIgnoresCase(t *testing.T) {
	stdout, err := os.ReadFile("services/testdata/windows2019.json")
	require.NoError(t, err)
	runtime, conn := newWindowsServiceRuntime(t, stdout, nil)

	cryptSvc := lookupService(t, runtime, "CryptSvc")
	for _, name := range []string{"cryptsvc", "CRYPTSVC", "cryptsvc.service"} {
		svc := lookupService(t, runtime, name)
		assert.Same(t, cryptSvc, svc, name)
		assert.Equal(t, "CryptSvc", svc.Name.Data, "the canonical name is reported")
		assert.True(t, svc.Installed.Data)
		assert.True(t, svc.Running.Data)
	}

	// The exact name still wins: wuauserv is listed in lower case.
	wu := lookupService(t, runtime, "WUAUSERV")
	assert.Equal(t, "wuauserv", wu.Name.Data)
	assert.True(t, wu.Installed.Data)

	assert.Equal(t, 1, conn.commands)
}

func TestInitServiceWindowsConcurrent(t *testing.T) {
	stdout, err := os.ReadFile("services/testdata/windows2019.json")
	require.NoError(t, err)
	runtime, conn := newWindowsServiceRuntime(t, stdout, nil)

	names := []string{"CryptSvc", "Power", "nginx", "wuauserv", "sshd", "PlugPlay"}
	var wg sync.WaitGroup
	for range 4 {
		for _, name := range names {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, res, err := initService(runtime, map[string]*llx.RawData{
					"name": llx.StringData(name),
				})
				assert.NoError(t, err)
				assert.NotNil(t, res)
			}()
		}
	}
	wg.Wait()
	assert.Equal(t, 1, conn.commands)
}

func TestInitServiceWindowsListError(t *testing.T) {
	cmdErr := errors.New("powershell failed")
	runtime, _ := newWindowsServiceRuntime(t, nil, cmdErr)

	_, res, err := initService(runtime, map[string]*llx.RawData{
		"name": llx.StringData("CryptSvc"),
	})
	require.Error(t, err)
	assert.Nil(t, res)
	assert.ErrorIs(t, err, cmdErr)
}

type serviceRecordingConnection struct {
	*mock.Connection
	commands []string
}

func (c *serviceRecordingConnection) RunCommand(command string) (*shared.Command, error) {
	c.commands = append(c.commands, command)
	return c.Connection.RunCommand(command)
}

func TestInitServiceUsesTargetedLookup(t *testing.T) {
	const versionCmd = "systemctl show --property=Version"
	const showCmd = "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup dbus.service"

	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "ubuntu",
			Version: "22.04",
			Family:  []string{"ubuntu", "linux"},
		},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			// systemd is the running init
			versionCmd: {Stdout: "Version=255.4-1ubuntu8\n"},
			showCmd: {
				Stdout: strings.Join([]string{
					"Id=dbus.service",
					"Description=D-Bus System Message Bus",
					"LoadState=loaded",
					"ActiveState=active",
					"UnitFileState=enabled",
					"",
				}, "\n"),
			},
		},
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {
				Path: "/sbin/init",
				StatData: mock.FileInfo{
					Mode: 0o755,
					Size: 1,
				},
			},
		},
	}))
	require.NoError(t, err)

	conn := &serviceRecordingConnection{Connection: mockConn}
	runtime := &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}

	_, res, err := initService(runtime, map[string]*llx.RawData{
		"name": llx.StringData("dbus"),
	})
	require.NoError(t, err)
	require.NotNil(t, res)

	svc := res.(*mqlService)
	assert.Equal(t, "dbus", svc.Name.Data)
	assert.True(t, svc.Installed.Data)
	assert.True(t, svc.Running.Data)
	assert.True(t, svc.Enabled.Data)
	assert.Equal(t, []string{versionCmd, showCmd}, conn.commands)
}

// unitTreeConnection serves the unit files of a container as its filesystem.
type unitTreeConnection struct {
	*serviceRecordingConnection
	fs afero.Fs
}

func (c *unitTreeConnection) FileSystem() afero.Fs { return c.fs }

// In a container built from a systemd distro, systemd is installed but not
// running, so the manager's Get lists every unit file to find one service.
// Every service() lookup listed them again, and resolved the manager again:
// a policy asking for twenty services ran the listing twenty times.
//
// Measured: debian:12 container with openssh-server, cron, nginx and systemd
// 252, where systemd is not PID 1 (the same fixture as
// TestSystemDServiceManagerGetWithoutRunningSystemd).
func TestInitServiceListsOnceWithoutRunningSystemd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("testdata needs Unix symlinks")
	}
	const notBooted = "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n"
	const listUnitFiles = "systemctl list-unit-files --type service --all '*.service'"
	unitFiles, err := os.ReadFile("services/testdata/systemctl-list-unit-files-debian12-container.txt")
	require.NoError(t, err)

	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "debian", Version: "12", Family: []string{"debian", "linux"}},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"systemctl show --property=Version":         {Stderr: notBooted, ExitStatus: 1},
			listUnitFiles:                               {Stdout: string(unitFiles)},
			"systemctl list-units --type service --all": {Stderr: notBooted, ExitStatus: 1},
		},
		Files: map[string]*mock.MockFileData{
			"/lib/systemd/system": {Path: "/lib/systemd/system", StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}},
		},
	}))
	require.NoError(t, err)
	rec := &serviceRecordingConnection{Connection: mockConn}
	runtime := &plugin.Runtime{
		Connection: &unitTreeConnection{
			serviceRecordingConnection: rec,
			fs:                         mountedfs.NewMountedFs("services/testdata/systemd-debian12-container"),
		},
		Resources: &syncx.Map[plugin.Resource]{},
	}

	ssh := lookupService(t, runtime, "ssh")
	assert.True(t, ssh.Installed.Data)
	assert.True(t, ssh.Enabled.Data)
	assert.False(t, ssh.Running.Data)
	assert.Equal(t, "OpenBSD Secure Shell server", ssh.Description.Data)

	assert.True(t, lookupService(t, runtime, "sudo.service").Masked.Data)
	assert.True(t, lookupService(t, runtime, "sshd").Enabled.Data, "an alias reports the unit it names")

	missing := lookupService(t, runtime, "missing")
	assert.False(t, missing.Installed.Data)

	listings := 0
	for _, cmd := range rec.commands {
		if cmd == listUnitFiles {
			listings++
		}
	}
	assert.Equal(t, 1, listings, rec.commands)
}

// Measured: macOS 27.2 (26B123) VM, 2026-12-05 (services/testdata/macos.toml):
// launchd lists runningboardd with pid 178, and sshd, which launchd starts
// per connection, with none. Fails if the PID column is not carried to the
// service, or a job without a process reads as an error.
func TestServiceProcessesLaunchd(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "macos", Family: []string{"unix", "darwin"}},
	}, mock.WithPath("./services/testdata/macos.toml"))
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	procs := lookupService(t, rt, "com.apple.runningboardd").GetProcesses()
	require.NoError(t, procs.Error)
	require.Len(t, procs.Data, 1)
	assert.Equal(t, int64(178), procs.Data[0].(*mqlProcess).Pid.Data)

	procs = lookupService(t, rt, "com.openssh.sshd").GetProcesses()
	require.NoError(t, procs.Error)
	assert.NotNil(t, procs.Data)
	assert.Empty(t, procs.Data)
}

// systemdHostConnection is a host booted with systemd that answers systemctl
// show with show and the pass over /proc/<pid>/cgroup with procs, recording
// every command it runs.
type systemdHostConnection struct {
	*mock.Connection
	show     string
	procs    string
	commands []string
}

func (c *systemdHostConnection) RunCommand(command string) (*shared.Command, error) {
	c.commands = append(c.commands, command)
	out, exit := "", 127
	switch {
	case strings.HasPrefix(command, "systemctl show "):
		out, exit = c.show, 0
	case strings.Contains(command, `<"$d/cgroup"`):
		out, exit = c.procs, 0
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: bytes.NewBufferString(""), ExitStatus: exit}, nil
}

// Synthetic: the systemctl show and /proc/<pid>/cgroup shapes measured in
// services.TestSystemdProcessesPids, for a service that keeps its workers in
// a group below its own. Fails if the service's name does not reach
// systemctl, if the processes below the unit's group are missed, or if
// asking a second service reads /proc again.
func TestServiceProcessesSystemd(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Version: "24.04", Family: []string{"debian", "linux", "unix", "os"}},
	}, mock.WithData(&mock.TomlData{Files: map[string]*mock.MockFileData{
		"/run/systemd/system":      {StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}},
		"/usr/lib/systemd/systemd": {StatData: mock.FileInfo{Mode: 0o755, Size: 1}},
	}}))
	require.NoError(t, err)
	conn := &systemdHostConnection{
		Connection: base,
		show:       "ControlGroup=/system.slice/web.service\nId=web.service\nNames=web.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n",
		procs:      "1\t0::/init.scope\n812\t0::/system.slice/web.service\n1407\t0::/system.slice/web.service/workers\n1500\t0::/system.slice/db.service\n",
	}
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	pidsOf := func(svc *services.Service) []int64 {
		res, err := createServiceResource(rt, svc)
		require.NoError(t, err)
		procs := res.(*mqlService).GetProcesses()
		require.NoError(t, procs.Error)
		pids := []int64{}
		for _, p := range procs.Data {
			pids = append(pids, p.(*mqlProcess).Pid.Data)
		}
		return pids
	}
	assert.Equal(t, []int64{812, 1407}, pidsOf(&services.Service{Name: "web", Type: "systemd", Installed: true, Running: true}))

	conn.show = "ControlGroup=/system.slice/db.service\nId=db.service\nNames=db.service\nLoadState=loaded\nActiveState=deactivating\nUnitFileState=enabled\n"
	// not active, and still running a process
	assert.Equal(t, []int64{1500}, pidsOf(&services.Service{Name: "db", Type: "systemd", Installed: true}))

	require.Len(t, conn.commands, 3, conn.commands)
	assert.Equal(t, "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup web.service", conn.commands[0])
	assert.Equal(t, "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup db.service", conn.commands[2])
}

// Synthetic: on a service manager whose processes are not read, the field is
// not applicable, never an empty list; a service that is not installed runs
// nothing. Fails if an unread manager reads as a service running nothing, or
// its error carries no kind.
func TestServiceProcessesOtherManagers(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "alpine", Version: "3.21", Family: []string{"linux", "unix", "os"}},
	})
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: base, Resources: &syncx.Map[plugin.Resource]{}}

	for _, manager := range []string{"openrc", "windows"} {
		res, err := createServiceResource(rt, &services.Service{Name: "sshd-" + manager, Type: manager, Installed: true, Running: true})
		require.NoError(t, err)
		procs := res.(*mqlService).GetProcesses()
		require.Error(t, procs.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(procs.Error), manager)
		assert.Contains(t, procs.Error.Error(), "not for "+manager)
	}

	// a systemd service where systemd cannot be asked is not known to run nothing
	res, err := createServiceResource(rt, &services.Service{Name: "sshd", Type: "systemd", Installed: true, Running: true})
	require.NoError(t, err)
	require.Error(t, res.(*mqlService).GetProcesses().Error)

	procs := missingServiceResource(rt, "nope").(*mqlService).GetProcesses()
	require.NoError(t, procs.Error)
	assert.Empty(t, procs.Data)
}

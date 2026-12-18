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
	const showCmd = "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description dbus.service"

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

// Measured: Oracle Solaris 11.4.86 (OCI), 2026-12-10. The svcprop lines of
// rpc/bind are copied from `svcprop svc:/network/rpc/bind:default`, and the
// sendmail stderr and exit code from svcprop on that image, where sendmail is
// not installed. Synthetic: sendmail listed by `svcs -a` all the same, as an
// instance deleted after the listing; no target showed this.
func newSmfPropertiesRuntime(t *testing.T) (*plugin.Runtime, *serviceRecordingConnection) {
	t.Helper()
	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "solaris",
			Version: "11.4",
			Family:  []string{"unix"},
		},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"svcs -a": {Stdout: "STATE          STIME           FMRI\n" +
				"legacy_run     22:02:03        lrc:/etc/rc2_d/S89PRESERVE\n" +
				"online         22:01:55        svc:/network/rpc/bind:default\n" +
				"online         22:01:55        svc:/network/smtp:sendmail\n"},
			"svcprop -p general/enabled '*'": {Stdout: "svc:/network/rpc/bind:default/:properties/general/enabled boolean true\n" +
				"svc:/network/smtp:sendmail/:properties/general/enabled boolean true\n"},
			"svcprop 'svc:/network/rpc/bind:default'": {Stdout: "general/complete astring \n" +
				"config/enable_tcpwrappers boolean false\n" +
				"config/local_only boolean true\n" +
				"start/exec astring /lib/svc/method/rpc-bind\\ %m\n"},
			"svcprop 'svc:/network/smtp:sendmail'": {
				Stderr:     "svcprop: Pattern 'svc:/network/smtp:sendmail' doesn't match any entities\n",
				ExitStatus: 1,
			},
		},
	}))
	require.NoError(t, err)
	conn := &serviceRecordingConnection{Connection: mockConn}
	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}, conn
}

func TestServicePropertiesSmf(t *testing.T) {
	runtime, conn := newSmfPropertiesRuntime(t)

	bind := lookupService(t, runtime, "svc:/network/rpc/bind:default")
	props := bind.GetProperties()
	require.NoError(t, props.Error)
	assert.Equal(t, map[string]any{
		"general/complete":          "",
		"config/local_only":         "true",
		"config/enable_tcpwrappers": "false",
		"start/exec":                "/lib/svc/method/rpc-bind %m",
	}, props.Data)

	// svcprop runs only for the service whose properties are read
	assert.Equal(t, []string{
		"svcs -a",
		"svcprop -p general/enabled '*'",
		"svcprop 'svc:/network/rpc/bind:default'",
	}, conn.commands)

	// an abbreviation resolves to the same instance
	abbrev := lookupService(t, runtime, "rpc/bind")
	assert.Equal(t, "svc:/network/rpc/bind:default", abbrev.Name.Data)
	assert.Equal(t, "true", abbrev.GetProperties().Data["config/local_only"])
}

func TestServicePropertiesSmfDeleted(t *testing.T) {
	runtime, _ := newSmfPropertiesRuntime(t)

	props := lookupService(t, runtime, "smtp:sendmail").GetProperties()
	require.Error(t, props.Error)
	assert.True(t, errors.Is(props.Error, llx.ErrNotFound))
}

func TestServicePropertiesNull(t *testing.T) {
	runtime, conn := newSmfPropertiesRuntime(t)

	legacy := lookupService(t, runtime, "lrc:/etc/rc2_d/S89PRESERVE").GetProperties()
	require.NoError(t, legacy.Error)
	assert.True(t, legacy.IsNull())

	missing := lookupService(t, runtime, "svc:/network/telnet:default").GetProperties()
	require.NoError(t, missing.Error)
	assert.True(t, missing.IsNull())

	res, err := createServiceResource(runtime, &services.Service{Name: "sshd", Type: "systemd", Installed: true})
	require.NoError(t, err)
	systemd := res.(*mqlService).GetProperties()
	require.NoError(t, systemd.Error)
	assert.True(t, systemd.IsNull())

	for _, c := range conn.commands {
		assert.NotContains(t, c, "svcprop '")
	}
}

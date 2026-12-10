// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/mountedfs"
)

func TestParseServiceSystemDUnitFiles(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "ubuntu",
			Family: []string{"ubuntu", "linux"},
		},
	}, mock.WithPath("./testdata/ubuntu2204.toml"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := mock.RunCommand("systemctl list-unit-files --type service --all '*.service'")
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, err)

	m, err := ParseServiceSystemDUnitFiles(c.Stdout)
	assert.Nil(t, err)
	assert.Equal(t, 263, len(m), "detected the right amount of services")

	// check first element
	assert.Equal(t, "accounts-daemon", m[0].Name, "service name detected")
	assert.Equal(t, "systemd", m[0].Type, "service type is added")

	// check last element
	assert.Equal(t, "x11-common", m[262].Name, "service name detected")
	assert.Equal(t, "systemd", m[262].Type, "service type is added")

	// check for masked element
	assert.Equal(t, "cryptdisks", m[30].Name, "service name detected")
	assert.Equal(t, true, m[30].Masked, "service is masked")
	assert.Equal(t, false, m[30].Static, "masked service is not static")

	// check for static element (alsa-restore is the third service, index 2)
	assert.Equal(t, "alsa-restore", m[2].Name, "service name detected")
	assert.Equal(t, true, m[2].Static, "service is static")
	assert.Equal(t, false, m[2].Enabled, "static service is not enabled")
	assert.Equal(t, false, m[2].Masked, "static service is not masked")

	// check that enabled service is not static
	assert.Equal(t, "accounts-daemon", m[0].Name, "service name detected")
	assert.Equal(t, false, m[0].Static, "enabled service is not static")
}

func TestParseServiceSystemDUnitFilesPhoton(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "photon",
			Family: []string{"linux", "unix", "os"},
		},
	}, mock.WithPath("./testdata/photon.toml"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := mock.RunCommand("systemctl list-unit-files --type service --all '*.service'")
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, err)

	m, err := ParseServiceSystemDUnitFiles(c.Stdout)
	assert.Nil(t, err)
	assert.Equal(t, 137, len(m), "detected the right amount of services")

	// check first element
	assert.Equal(t, "autovt@", m[0].Name, "service name detected")
	assert.Equal(t, "systemd", m[0].Type, "service type is added")

	// check last element
	assert.Equal(t, "vmtoolsd", m[136].Name, "service name detected")
	assert.Equal(t, "systemd", m[136].Type, "service type is added")

	// check for masked element
	assert.Equal(t, "dracut-pre-udev", m[30].Name, "service name detected")
	assert.Equal(t, false, m[30].Masked, "service is not masked")
}

// Every service reads with the flags systemctl derives from its unit-file
// state, the state systemd 252 reports for the same tree (the
// .list-unit-files.txt next to each fixture). An alias reports the state of
// the unit it names, as the systemctl path does.
func TestSystemdFS(t *testing.T) {
	if runtime.GOOS == "windows" {
		// the fixtures rely on symlinks with absolute Unix targets, which a
		// Windows checkout turns into plain files.
		t.Skip("the fixtures need Unix symlinks")
	}
	for _, fixture := range []string{"systemd", "systemd-debian12-container", "systemd-states"} {
		t.Run(fixture, func(t *testing.T) {
			s := SystemdFSServiceManager{Fs: mountedfs.NewMountedFs(filepath.Join("testdata", fixture))}
			services, err := s.List()
			require.NoError(t, err)
			byName := map[string]*Service{}
			for _, svc := range services {
				byName[svc.Name] = svc
			}

			states := readListUnitFiles(t, filepath.Join("testdata", fixture+".list-unit-files.txt"))
			units, err := readSystemdUnitFiles(s.Fs, ".service")
			require.NoError(t, err)
			targets := map[string]string{}
			for _, u := range units {
				targets[u.Name] = u.Target
			}
			listed := 0
			for unit, state := range states {
				name, ok := strings.CutSuffix(unit, ".service")
				if !ok {
					continue
				}
				listed++
				require.Contains(t, byName, name)
				svc := byName[name]
				if state == "alias" {
					state = states[targets[unit]]
				}
				var enabled, masked, static bool
				applyUnitFileState(&enabled, &masked, &static, state)
				assert.Equal(t, "systemd", svc.Type, name)
				assert.True(t, svc.Installed, name)
				assert.Equal(t, enabled, svc.Enabled, name)
				assert.Equal(t, masked, svc.Masked, name)
				assert.Equal(t, static, svc.Static, name)
			}
			// nothing but the unit files and enabled instances: a unit that
			// is only named by another one's Wants= is not a service here
			instances := 0
			for _, svc := range services {
				if isSystemdInstanceUnit(svc.Name + ".service") {
					instances++
				}
			}
			assert.Equal(t, listed+instances, len(services))
		})
	}

	s := SystemdFSServiceManager{Fs: mountedfs.NewMountedFs("testdata/systemd")}
	masked, err := s.Get("masked")
	require.NoError(t, err)
	assert.Equal(t, &Service{Name: "masked", Description: "masked.service", State: ServiceUnknown, Type: "systemd",
		Installed: true, Masked: true}, masked)
	_, err = s.Get("aliased-missing")
	assert.ErrorIs(t, err, ErrServiceNotFound, "named by Wants= but not on disk")
	// a unit file linked from outside the search path is read through the
	// link
	sshd, err := s.Get("sshd")
	require.NoError(t, err)
	assert.Equal(t, "OpenBSD Secure Shell server", sshd.Description)
	assert.Equal(t, "/tmp/sshd.service", sshd.Path)
}

type recordingConnection struct {
	*mock.Connection
	commands []string
}

func (c *recordingConnection) RunCommand(command string) (*shared.Command, error) {
	c.commands = append(c.commands, command)
	return c.Connection.RunCommand(command)
}

func TestParseServiceSystemDShow(t *testing.T) {
	services, err := ParseServiceSystemDShow(strings.NewReader(strings.Join([]string{
		"Id=ssh.service",
		"Description=OpenBSD Secure Shell server",
		"LoadState=loaded",
		"ActiveState=inactive",
		"UnitFileState=disabled",
		"",
		"Id=systemd-journald.service",
		"Description=Journal Service",
		"LoadState=loaded",
		"ActiveState=active",
		"UnitFileState=static",
		"",
	}, "\n")))
	require.NoError(t, err)
	require.Len(t, services, 2)

	assert.Equal(t, &Service{
		Name:        "ssh",
		Description: "OpenBSD Secure Shell server",
		Installed:   true,
		Running:     false,
		Enabled:     false,
		Masked:      false,
		Static:      false,
		Type:        "systemd",
	}, services["ssh"])
	assert.Equal(t, &Service{
		Name:        "systemd-journald",
		Description: "Journal Service",
		Installed:   true,
		Running:     true,
		Enabled:     false,
		Masked:      false,
		Static:      true,
		Type:        "systemd",
	}, services["systemd-journald"])
}

func TestParseServiceSystemDShowNotFoundIsNotEnabled(t *testing.T) {
	// A unit whose definition no longer exists (LoadState=not-found) can still
	// report a leftover UnitFileState such as "enabled" (e.g. a dangling
	// enablement symlink left behind by a removed package). It must not be
	// reported as enabled/masked/static, which would contradict installed=false.
	services, err := ParseServiceSystemDShow(strings.NewReader(strings.Join([]string{
		"Id=systemd-journal-upload.service",
		"Description=Journal Remote Upload Service",
		"LoadState=not-found",
		"ActiveState=inactive",
		"UnitFileState=enabled",
		"",
	}, "\n")))
	require.NoError(t, err)
	require.Len(t, services, 1)

	assert.Equal(t, &Service{
		Name:        "systemd-journal-upload",
		Description: "Journal Remote Upload Service",
		Installed:   false,
		Running:     false,
		Enabled:     false,
		Masked:      false,
		Static:      false,
		Type:        "systemd",
	}, services["systemd-journal-upload"])
}

func TestSystemDServiceManagerGetUsesTargetedShow(t *testing.T) {
	const showCmd = "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup dbus.service"

	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "ubuntu",
			Family: []string{"ubuntu", "linux"},
		},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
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
	}))
	require.NoError(t, err)

	conn := &recordingConnection{Connection: mockConn}
	mgr := &SystemDServiceManager{conn: conn}

	service, err := mgr.Get("dbus")
	require.NoError(t, err)
	assert.Equal(t, &Service{
		Name:        "dbus",
		Description: "D-Bus System Message Bus",
		Installed:   true,
		Running:     true,
		Enabled:     true,
		Masked:      false,
		Static:      false,
		Type:        "systemd",
	}, service)
	assert.Equal(t, []string{showCmd}, conn.commands)
}

func TestSystemDServiceManagerGetReturnsNotFound(t *testing.T) {
	const showCmd = "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup missing.service"

	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "ubuntu",
			Family: []string{"ubuntu", "linux"},
		},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			showCmd: {
				Stdout: strings.Join([]string{
					"Id=missing.service",
					"Description=missing.service",
					"LoadState=not-found",
					"ActiveState=inactive",
					"UnitFileState=",
					"",
				}, "\n"),
			},
		},
	}))
	require.NoError(t, err)

	conn := &recordingConnection{Connection: mockConn}
	mgr := &SystemDServiceManager{conn: conn}

	service, err := mgr.Get("missing")
	require.Nil(t, service)
	require.ErrorIs(t, err, ErrServiceNotFound)
	assert.Equal(t, []string{showCmd}, conn.commands)
}

func TestParseSystemdListUnits(t *testing.T) {
	input := strings.NewReader(strings.Join([]string{
		"  UNIT                               LOAD      ACTIVE   SUB     DESCRIPTION",
		"  accounts-daemon.service            loaded    active   running Accounts Service",
		"  acpid.service                      loaded    inactive dead    ACPI Events Daemon",
		"  apparmor.service                   loaded    active   exited  Load AppArmor profiles",
		"● auditd.service                     not-found inactive dead    auditd.service",
		"  cron.service                       loaded    active   running Regular background program processing daemon",
		"  ssh.service                        loaded    inactive dead    OpenBSD Secure Shell server",
		"  dbus.target                        loaded    active   active  D-Bus",
		"",
		"LOAD   = Reflects whether the unit definition was properly loaded.",
		"ACTIVE = The high-level unit activation state, i.e. generalization of SUB.",
		"SUB    = The low-level unit activation state, values depend on unit type.",
		"",
		"7 loaded units listed.",
		"",
	}, "\n"))

	services, err := ParseSystemdListUnits(input)
	require.NoError(t, err)
	// 6 .service units (dbus.target is excluded)
	require.Len(t, services, 6)

	// Active running service
	assert.Equal(t, "accounts-daemon", services["accounts-daemon"].Name)
	assert.True(t, services["accounts-daemon"].Running)
	assert.True(t, services["accounts-daemon"].Installed)
	assert.Equal(t, "Accounts Service", services["accounts-daemon"].Description)

	// Inactive (dead) service
	assert.False(t, services["acpid"].Running)
	assert.True(t, services["acpid"].Installed)

	// Active but exited (oneshot that ran successfully)
	assert.True(t, services["apparmor"].Running)
	assert.Equal(t, "Load AppArmor profiles", services["apparmor"].Description)

	// Not-found unit (preceded by bullet)
	assert.False(t, services["auditd"].Running)
	assert.False(t, services["auditd"].Installed)

	// SSH - inactive
	assert.False(t, services["ssh"].Running)
	assert.Equal(t, "OpenBSD Secure Shell server", services["ssh"].Description)

	// Non-.service unit should be excluded
	assert.Nil(t, services["dbus"])
}

func TestParseServiceSystemDShowMergedRecords(t *testing.T) {
	// Simulates what happens when systemctl show skips a template unit and
	// doesn't output a blank-line separator between adjacent records.
	services, err := ParseServiceSystemDShow(strings.NewReader(strings.Join([]string{
		"Id=svc-before.service",
		"Description=Before Template",
		"LoadState=loaded",
		"ActiveState=active",
		"UnitFileState=enabled",
		// No blank line here — template was skipped by systemctl show
		"Id=svc-after.service",
		"Description=After Template",
		"LoadState=loaded",
		"ActiveState=inactive",
		"UnitFileState=disabled",
		"",
	}, "\n")))
	require.NoError(t, err)
	require.Len(t, services, 2)

	assert.Equal(t, &Service{
		Name:        "svc-before",
		Description: "Before Template",
		Installed:   true,
		Running:     true,
		Enabled:     true,
		Type:        "systemd",
	}, services["svc-before"])
	assert.Equal(t, &Service{
		Name:        "svc-after",
		Description: "After Template",
		Installed:   true,
		Running:     false,
		Enabled:     false,
		Type:        "systemd",
	}, services["svc-after"])
}

func TestSystemDServiceManagerListUsesListUnits(t *testing.T) {
	const listFilesCmd = "systemctl list-unit-files --type service --all '*.service'"
	const listUnitsCmd = "systemctl list-units --type service --all"
	const showGammaCmd = "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup gamma.service"

	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "ubuntu",
			Family: []string{"ubuntu", "linux"},
		},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			showGammaCmd: {
				Stdout: strings.Join([]string{
					"Id=gamma.service",
					"Names=gamma.service",
					"Description=Gamma Service",
					"LoadState=loaded",
					"ActiveState=inactive",
					"UnitFileState=disabled",
					"",
				}, "\n"),
			},
			listFilesCmd: {
				Stdout: strings.Join([]string{
					"UNIT FILE STATE PRESET",
					"alpha.service enabled enabled",
					"beta.service static enabled",
					"gamma.service disabled enabled",
					"template@.service static enabled",
					"4 unit files listed.",
					"",
				}, "\n"),
			},
			listUnitsCmd: {
				Stdout: strings.Join([]string{
					"  UNIT              LOAD   ACTIVE   SUB     DESCRIPTION",
					"  alpha.service     loaded active   running Alpha Service",
					"  beta.service      loaded inactive dead    Beta Service",
					"",
					"LOAD   = ...",
					"ACTIVE = ...",
					"SUB    = ...",
					"",
					"2 loaded units listed.",
					"",
				}, "\n"),
			},
		},
	}))
	require.NoError(t, err)

	conn := &recordingConnection{Connection: mockConn}
	mgr := &SystemDServiceManager{conn: conn}

	services, err := mgr.List()
	require.NoError(t, err)
	require.Len(t, services, 4)
	// list-unit-files + list-units, then one show for the unit file that is
	// not loaded (gamma); the template is never shown; the release decides
	// whether SysV init scripts need listing
	assert.Equal(t, []string{listFilesCmd, listUnitsCmd, showGammaCmd, "systemctl --version"}, conn.commands)

	servicesMap := map[string]*Service{}
	for _, service := range services {
		servicesMap[service.Name] = service
	}

	// alpha: in both list-unit-files (enabled) and list-units (active)
	assert.Equal(t, "Alpha Service", servicesMap["alpha"].Description)
	assert.True(t, servicesMap["alpha"].Running)
	assert.True(t, servicesMap["alpha"].Enabled)

	// beta: in both, but inactive
	assert.Equal(t, "Beta Service", servicesMap["beta"].Description)
	assert.False(t, servicesMap["beta"].Running)
	assert.True(t, servicesMap["beta"].Static)

	// gamma: only in list-unit-files (not loaded), Running stays false and
	// the description comes from systemctl show
	assert.False(t, servicesMap["gamma"].Running)
	assert.False(t, servicesMap["gamma"].Enabled)
	assert.Equal(t, "Gamma Service", servicesMap["gamma"].Description)

	// template@: only in list-unit-files, correctly not running
	assert.False(t, servicesMap["template@"].Running)
	assert.True(t, servicesMap["template@"].Static)
}

// failingReader stands in for a stdout pipe that breaks mid-read.
type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

// TestParseServiceSystemDUnitFilesErrorKinds pins the distinction List() relies
// on: an unusable listing means systemd is not the running init and the caller
// should read the units off disk, while a broken stdout is an IO fault that has
// to surface. Both used to arrive as an undifferentiated error, so a failed read
// degraded into a filesystem listing that looked like a real answer.
func TestParseServiceSystemDUnitFilesErrorKinds(t *testing.T) {
	t.Run("empty output is a systemctl no-output error", func(t *testing.T) {
		_, err := ParseServiceSystemDUnitFiles(strings.NewReader(""))
		require.Error(t, err)
		assert.ErrorIs(t, err, errSystemctlNoOutput)
	})

	t.Run("read failure is not a systemctl no-output error", func(t *testing.T) {
		readErr := errors.New("connection reset by peer")
		_, err := ParseServiceSystemDUnitFiles(failingReader{err: readErr})
		require.Error(t, err)
		assert.NotErrorIs(t, err, errSystemctlNoOutput,
			"a broken stdout must not be mistaken for systemd being absent")
		assert.ErrorIs(t, err, readErr, "the underlying read error stays inspectable")
	})
}

// `systemctl list-units --type service --all` on Rocky Linux 9 (systemd 252)
// while g04-slow.service has a queued start job, which adds a JOB column.
func TestParseSystemdListUnitsJobColumn(t *testing.T) {
	data, err := os.ReadFile("testdata/rocky9-list-units-job-column.txt")
	require.NoError(t, err)

	services, err := ParseSystemdListUnits(strings.NewReader(string(data)))
	require.NoError(t, err)

	require.Contains(t, services, "g04-slow")
	assert.Equal(t, "g04 slow start job", services["g04-slow"].Description)
	assert.False(t, services["g04-slow"].Running)
	// rows without a job, and failed rows marked with "●", keep their whole
	// description
	assert.Equal(t, "g04 denylist unit", services["g04-deny"].Description)
	assert.Equal(t, "g04 failing unit", services["g04-fail"].Description)
	assert.Equal(t, "dnf makecache", services["dnf-makecache"].Description)
}

func TestSystemdListUnitsJobColumn(t *testing.T) {
	assert.Equal(t, -1, systemdListUnitsJobColumn("  UNIT          LOAD   ACTIVE SUB     DESCRIPTION\n  a.service     loaded active running start job\n"))
	assert.Equal(t, -1, systemdListUnitsJobColumn(""))
	assert.Equal(t, 48, systemdListUnitsJobColumn("  UNIT                LOAD   ACTIVE     SUB     JOB   DESCRIPTION\n"))
}

// unitFilesConn is a mock connection whose file system is a unit tree.
type unitFilesConn struct {
	*mock.Connection
	fs afero.Fs
}

func (c *unitFilesConn) FileSystem() afero.Fs { return c.fs }

const systemdNotBooted = "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n"

// A debian:12 container with openssh-server, cron, nginx and systemd 252
// installed, where systemd is not PID 1. systemctl show needs the bus and
// prints nothing; list-unit-files reads the unit files and works.
func TestSystemDServiceManagerGetWithoutRunningSystemd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("testdata needs Unix symlinks")
	}
	unitFiles, err := os.ReadFile("testdata/systemctl-list-unit-files-debian12-container.txt")
	require.NoError(t, err)

	show := func(unit string) string {
		return "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup " + unit
	}
	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "debian", Version: "12", Family: []string{"debian", "linux"}},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			show("ssh.service"):     {Stderr: systemdNotBooted, ExitStatus: 1},
			show("sudo.service"):    {Stderr: systemdNotBooted, ExitStatus: 1},
			show("missing.service"): {Stderr: systemdNotBooted, ExitStatus: 1},
			"systemctl list-unit-files --type service --all '*.service'": {Stdout: string(unitFiles)},
			"systemctl list-units --type service --all":                  {Stderr: systemdNotBooted, ExitStatus: 1},
		},
	}))
	require.NoError(t, err)
	// the unit files of the same container
	mgr := &SystemDServiceManager{conn: &unitFilesConn{Connection: mockConn, fs: mountedfs.NewMountedFs("testdata/systemd-debian12-container")}}

	ssh, err := mgr.Get("ssh")
	require.NoError(t, err)
	assert.True(t, ssh.Installed)
	assert.True(t, ssh.Enabled)
	assert.False(t, ssh.Running)

	sudo, err := mgr.Get("sudo")
	require.NoError(t, err)
	assert.True(t, sudo.Masked)

	_, err = mgr.Get("missing")
	require.ErrorIs(t, err, ErrServiceNotFound)

	// systemctl show cannot answer without systemd, so the descriptions
	// come from the unit files
	assert.Equal(t, "OpenBSD Secure Shell server", ssh.Description)
	sshd, err := mgr.Get("sshd")
	require.NoError(t, err)
	assert.True(t, sshd.Enabled)
}

// The unit tree of the same container before systemd was installed: no
// default.target, so walking from it found nothing, and every service read
// as not installed.
func TestSystemdFSWithoutDefaultTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("testdata needs Unix symlinks")
	}
	s := SystemdFSServiceManager{Fs: mountedfs.NewMountedFs("testdata/systemd-debian12-container")}

	services, err := s.List()
	require.NoError(t, err)
	byName := map[string]*Service{}
	for _, svc := range services {
		byName[svc.Name] = svc
	}

	// enabled: linked from multi-user.target.wants
	for _, name := range []string{"ssh", "cron", "nginx", "rsyslog", "e2scrub_reap"} {
		require.Contains(t, byName, name)
		assert.True(t, byName[name].Installed, name)
		assert.True(t, byName[name].Enabled, name)
		assert.False(t, byName[name].Static, name)
	}
	// static: no [Install] section, not linked anywhere
	for _, name := range []string{"apt-daily", "pam_namespace", "logrotate", "fstrim"} {
		require.Contains(t, byName, name)
		assert.True(t, byName[name].Installed, name)
		assert.False(t, byName[name].Enabled, name)
		assert.True(t, byName[name].Static, name)
	}
	require.Contains(t, byName, "sudo")
	assert.True(t, byName["sudo"].Masked)
	assert.False(t, byName["sudo"].Enabled)

	// an alias is listed with the state of the unit it names, as systemctl
	// lists it
	require.Contains(t, byName, "sshd")
	assert.True(t, byName["sshd"].Enabled)
	assert.Equal(t, byName["ssh"].Description, byName["sshd"].Description)
	require.Contains(t, byName, "syslog")
	assert.True(t, byName["syslog"].Enabled)

	ssh, err := s.Get("ssh")
	require.NoError(t, err)
	assert.True(t, ssh.Enabled)
}

// ssh.service orders itself After=auditd.service and rsyslog.service is also
// reached as syslog.service. Each is one service, and rsyslog stays enabled
// whichever copy the walk saw first.
func TestSystemdFSAliasIsOneService(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("testdata needs Unix symlinks")
	}
	s := SystemdFSServiceManager{Fs: mountedfs.NewMountedFs("testdata/systemd-debian12-container")}
	for range 20 {
		services, err := s.List()
		require.NoError(t, err)
		var rsyslog []*Service
		for _, svc := range services {
			if svc.Name == "rsyslog" {
				rsyslog = append(rsyslog, svc)
			}
		}
		require.Len(t, rsyslog, 1)
		assert.True(t, rsyslog[0].Enabled)
	}
}

// Measured: Debian 13.8 container booted with systemd 257 (257.13-1~deb13u1)
// on cgroup v2, 2026-12-09. systemdShowDebian13 is what
// `systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup`
// printed for transient units started with systemd-run and two of the
// system's own, and procCgroupsDebian13 what procCgroupScript printed.
//   - deleg.service has Delegate=yes, and its one process was moved into a
//     group below the unit's own, whose cgroup.procs then read empty.
//   - cpu.service is kept in "_cpu.service": systemd escapes a group name
//     the kernel could take for a controller file.
//   - a\x2db.service keeps its backslash in both outputs.
//   - oneshot.service (Type=oneshot, RemainAfterExit=yes) is active and has
//     no control group left.
//   - nosuch.service is a unit systemd does not know.
const systemdShowDebian13 = `ControlGroup=/system.slice/deleg.service
Id=deleg.service
Names=deleg.service
Description=[systemd-run] /usr/bin/sleep 1000
LoadState=loaded
ActiveState=active
UnitFileState=transient

ControlGroup=/system.slice/a\x2db.service
Id=a\x2db.service
Names="a\\x2db.service"
Description=[systemd-run] /usr/bin/sleep 1001
LoadState=loaded
ActiveState=active
UnitFileState=transient

ControlGroup=/system.slice/_cpu.service
Id=cpu.service
Names=cpu.service
Description=[systemd-run] /usr/bin/sleep 1002
LoadState=loaded
ActiveState=active
UnitFileState=transient

ControlGroup=
Id=oneshot.service
Names=oneshot.service
Description=[systemd-run] /usr/bin/true
LoadState=loaded
ActiveState=active
UnitFileState=transient

ControlGroup=
Id=nosuch.service
Names=nosuch.service
Description=nosuch.service
LoadState=not-found
ActiveState=inactive
UnitFileState=

ControlGroup=/system.slice/systemd-journald.service
Id=systemd-journald.service
Names=systemd-journald.service
Description=Journal Service
LoadState=loaded
ActiveState=active
UnitFileState=static
`

const procCgroupsDebian13 = "1\t0::/init.scope\n" +
	"107\t0::/system.slice/deleg.service/payload\n" +
	"109\t0::/system.slice/a\\x2db.service\n" +
	"111\t0::/system.slice/_cpu.service\n" +
	"113\t0::/system.slice/system-tpl.slice/tpl@one\\x20two.service\n" +
	"126\t0::/init.scope\n" +
	"31\t0::/system.slice/systemd-journald.service\n" +
	"74\t0::/system.slice/dbus.service\n" +
	"75\t0::/system.slice/systemd-logind.service\n" +
	"84\t0::/system.slice/system-getty.slice/getty@tty1.service\n"

// systemdProcsConnection answers systemctl show with show and the pass over
// /proc with procs, recording every command it runs.
type systemdProcsConnection struct {
	*mock.Connection
	show     string
	showExit int
	procs    string
	commands []string
}

func (c *systemdProcsConnection) RunCommand(command string) (*shared.Command, error) {
	c.commands = append(c.commands, command)
	out, exit := "", 0
	switch {
	case strings.HasPrefix(command, "systemctl show --property=Version"):
		out = "Version=257\n"
	case strings.HasPrefix(command, "systemctl show "):
		out, exit = c.show, c.showExit
	case command == procCgroupScript:
		out = c.procs
	default:
		exit = 127
	}
	return &shared.Command{
		Command:    command,
		Stdout:     bytes.NewBufferString(out),
		Stderr:     bytes.NewBufferString(""),
		ExitStatus: exit,
	}, nil
}

// newSystemdProcsConnection is a Linux host, with systemd as its running init
// when booted is set.
func newSystemdProcsConnection(t *testing.T, booted bool, show, procs string) *systemdProcsConnection {
	t.Helper()
	files := map[string]*mock.MockFileData{}
	if booted {
		files["/run/systemd/system"] = &mock.MockFileData{StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}}
	}
	base, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "debian", Version: "13", Family: []string{"debian", "linux", "unix", "os"}},
	}, mock.WithData(&mock.TomlData{Files: files}))
	require.NoError(t, err)
	return &systemdProcsConnection{Connection: base, show: show, procs: procs}
}

// Measured (systemdShowDebian13, procCgroupsDebian13): the processes of a
// service are those of its control group and of every group below it, under
// the group name systemd reports. Fails if only the unit's own group is read
// (deleg reads empty), if the path is built from the unit name (cpu reads
// empty), or if a unit systemd keeps no group for reads as an error.
func TestSystemdProcessesPids(t *testing.T) {
	conn := newSystemdProcsConnection(t, true, systemdShowDebian13, procCgroupsDebian13)
	procs := NewSystemdProcesses(&SystemDServiceManager{conn: conn})
	others := []string{"deleg", `a\x2db`, "cpu", "oneshot", "nosuch", "systemd-journald", "tpl@"}

	// the first service asked about brings the others along
	pids, err := procs.Pids("deleg", others)
	require.NoError(t, err)
	assert.Equal(t, []int64{107}, pids)

	for name, want := range map[string][]int64{
		"deleg.service":    {107},
		`a\x2db`:           {109},
		"cpu":              {111},
		"systemd-journald": {31},
		"oneshot":          {},
		"nosuch":           {},
		// a template runs nothing itself
		"tpl@": {},
	} {
		pids, err := procs.Pids(name, others)
		require.NoError(t, err, name)
		assert.Equal(t, want, pids, name)
	}

	// one show for every service, the template left out, and one pass over /proc
	require.Len(t, conn.commands, 2, conn.commands)
	assert.Equal(t, `systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState,Description,ControlGroup deleg.service 'a\x2db.service' cpu.service oneshot.service nosuch.service systemd-journald.service`, conn.commands[0])
	assert.Equal(t, procCgroupScript, conn.commands[1])
}

// Measured (systemdShowDebian13, procCgroupsDebian13): a service systemctl
// show already answered for, as a lookup by name does, is not asked about
// again. Fails if the control group is not read from the show record, or the
// seeded group is ignored.
func TestSystemdProcessesSeed(t *testing.T) {
	shown, err := ParseServiceSystemDShow(strings.NewReader(systemdShowDebian13))
	require.NoError(t, err)

	conn := newSystemdProcsConnection(t, true, "", procCgroupsDebian13)
	procs := NewSystemdProcesses(&SystemDServiceManager{conn: conn})
	procs.Seed(shown["cpu"])
	procs.Seed(nil)

	pids, err := procs.Pids("cpu", nil)
	require.NoError(t, err)
	assert.Equal(t, []int64{111}, pids)
	assert.Equal(t, []string{procCgroupScript}, conn.commands)
}

// Synthetic: a unit that is stopping (ActiveState=deactivating) still has a
// control group with a process in it; no target showed this. Fails if a unit
// that is not active reads as running nothing without its group being read.
func TestSystemdProcessesPidsNotActive(t *testing.T) {
	show := "ControlGroup=/app.slice/slow.service\nId=slow.service\nNames=slow.service\nLoadState=loaded\nActiveState=deactivating\nUnitFileState=enabled\n"
	conn := newSystemdProcsConnection(t, true, show, "1\t0::/init.scope\n900\t0::/app.slice/slow.service\n901\t0::/app.slice/slow.service2\n")
	procs := NewSystemdProcesses(&SystemDServiceManager{conn: conn})

	pids, err := procs.Pids("slow", nil)
	require.NoError(t, err)
	// slow.service2 is another group, not one below slow.service
	assert.Equal(t, []int64{900}, pids)
}

// Synthetic: what cannot be read is an error, never a service that runs
// nothing; no target showed these. Fails if any of them reads as empty.
func TestSystemdProcessesPidsUnread(t *testing.T) {
	// systemd is running and systemctl reports no control group property
	conn := newSystemdProcsConnection(t, true, "Id=ssh.service\nLoadState=loaded\nActiveState=active\n", procCgroupsDebian13)
	procs := NewSystemdProcesses(&SystemDServiceManager{conn: conn})
	_, err := procs.Pids("ssh", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not read the control group of ssh.service")
	// asked once, not again for every field that reads it
	_, err = procs.Pids("ssh", nil)
	require.Error(t, err)
	assert.Len(t, conn.commands, 1)

	// /proc shows the scanning user only its own processes (hidepid): pid 1
	// is not among them
	conn = newSystemdProcsConnection(t, true, systemdShowDebian13, "4100\t0::/user.slice/user-1000.slice/session-3.scope\n")
	procs = NewSystemdProcesses(&SystemDServiceManager{conn: conn})
	_, err = procs.Pids("systemd-journald", nil)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

// Synthetic: systemd is installed but is not the running init, as in a
// container, so systemctl answers nothing and no unit runs. Fails if that
// reads as an error.
func TestSystemdProcessesPidsNotBooted(t *testing.T) {
	conn := newSystemdProcsConnection(t, false, "", "1\t0::/\n")
	conn.showExit = 1
	procs := NewSystemdProcesses(&SystemDServiceManager{conn: conn})

	pids, err := procs.Pids("ssh", nil)
	require.NoError(t, err)
	assert.Equal(t, []int64{}, pids)
}

// Measured (procCgroupsDebian13) for cgroup v2. Synthetic for cgroup v1 and
// hybrid mode, in the format cgroups(7) documents; no target showed them:
// systemd tracks its units in the name=systemd hierarchy there, and a
// controller hierarchy is not where they are.
func TestParseProcCgroups(t *testing.T) {
	procs, err := ParseProcCgroups(strings.NewReader(procCgroupsDebian13))
	require.NoError(t, err)
	assert.Len(t, procs, 10)
	assert.Equal(t, "/system.slice/deleg.service/payload", procs[107])
	assert.Equal(t, `/system.slice/system-tpl.slice/tpl@one\x20two.service`, procs[113])

	procs, err = ParseProcCgroups(strings.NewReader(strings.Join([]string{
		// cgroup v1
		"640\t1:name=systemd:/system.slice/cron.service",
		// hybrid: the unified hierarchy first, then name=systemd
		"700\t0::/system.slice/ssh.service",
		"700\t1:name=systemd:/system.slice/ssh.service",
		// a line the script does not print, and one that is not a pid
		"710\t4:memory:/system.slice/other.service",
		"self\t0::/",
	}, "\n")))
	require.NoError(t, err)
	assert.Equal(t, map[int64]string{
		640: "/system.slice/cron.service",
		700: "/system.slice/ssh.service",
	}, procs)
}

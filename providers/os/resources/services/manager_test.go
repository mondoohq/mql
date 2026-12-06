// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package services_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/services"
)

func TestManagerMacos(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "macos",
			Family: []string{"unix", "darwin"},
		},
	}, mock.WithPath("./testdata/macos.toml"))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 9, len(serviceList))
}

func TestManagerDragonflybsd5(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "dragonflybsd",
			Family: []string{"bsd", "unix", "os"},
		},
	}, mock.WithPath("./testdata/dragonfly5.toml"))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 11, len(serviceList))
}

func TestManagerOpenBsd6(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "openbsd",
			Family: []string{"bsd", "unix", "os"},
		},
	}, mock.WithPath("./testdata/openbsd6.toml"))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 70, len(serviceList))
}

func TestManagerWindows(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "windows",
			Family: []string{"windows", "os"},
		},
	}, mock.WithPath("./testdata/windows2019.toml"))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 1, len(serviceList))
}

func TestManagerUbuntu2204(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "ubuntu",
			Version: "22.04",
			Family:  []string{"ubuntu", "linux", "unix", "os"},
		},
	}, mock.WithPath("./testdata/ubuntu2204.toml"))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 263, len(serviceList))
}

func TestManagerPhoton(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "photon",
			Version: "3.0",
			Family:  []string{"linux", "unix", "os"},
		},
	}, mock.WithPath("./testdata/photon.toml"))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 137, len(serviceList))
}

func TestManagerCumulus(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "cumulus-linux",
			Version: "5.12.1",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Cumulus Linux")
}

func TestManagerRaspbian(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "raspbian",
			Version: "13",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Raspbian")
}

func TestManagerArch(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "arch",
			Version: "unknown",
			Family:  []string{"arch", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Arch Linux")
}

func TestManagerParrot(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "parrot",
			Version: "5.3",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Parrot Linux")
}

func TestManagerOpenSuseMicroOs(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "opensuse-microos",
			Version: "20211224",
			Family:  []string{"suse", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for OpenSUSE MicroOS")
}

// Synthetic: Leap Micro numbers its releases 6.x, which the generic suse
// branch reads as pre-SLE 12 and answers with SysV init.
func TestManagerOpenSuseLeapMicro(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "opensuse-leap-micro",
			Version: "6.1",
			Family:  []string{"suse", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for openSUSE Leap Micro")
}

func TestManagerSuseMicroOs(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "suse-microos",
			Version: "5.1",
			Family:  []string{"suse", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for SUSE MicroOS")
}

func TestManagerCos(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "cos",
			Version: "97",
			Family:  []string{"linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for COS")
}

func TestManagerOpenEuler(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "openeuler",
			Version: "24.03",
			Family:  []string{"euler", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for OpenEuler")
}

func TestManagerKali(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "kali",
			Version: "2019.4",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Kali Linux")
}

func TestManagerMageia(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "mageia",
			Version: "9",
			Family:  []string{"linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Mageia Linux")
}

func TestManagerCloudLinux(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "cloudlinux",
			Version: "9.0",
			Family:  []string{"redhat", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for CloudLinux")
}

// Alibaba Cloud Linux reports VERSION_ID 3, which the redhat branch read as a
// RHEL major below 7 and handed to upstart: services came back empty on a
// systemd host.
func TestManagerAlibabaCloudLinux(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "alinux",
			Version: "3",
			Family:  []string{"redhat", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Alibaba Cloud Linux")
}

func TestManagerElementary(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "elementary",
			Version: "7",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Elementary Linux")
}

// MX Linux installs both sysvinit and systemd and boots sysvinit unless
// systemd is picked at the boot menu. Handing it to systemd regardless meant
// a sysvinit host listed its services from unit files on disk, none of them
// running. /run/systemd/system exists only while systemd is PID 1.
func TestManagerMXLinux(t *testing.T) {
	tests := []struct {
		name     string
		files    map[string]*mock.MockFileData
		expected string
	}{
		{
			name: "booted with sysvinit",
			files: map[string]*mock.MockFileData{
				"/sbin/init":                      {},
				"/lib/systemd/systemd":            {},
				"/lib/systemd/system/ssh.service": {},
			},
			expected: "SysV Service Manager",
		},
		{
			// sd_booted(3) wants the directory, not just something at the path
			name: "regular file at the systemd marker",
			files: map[string]*mock.MockFileData{
				"/sbin/init":           {},
				"/lib/systemd/systemd": {},
				"/run/systemd/system":  {},
			},
			expected: "SysV Service Manager",
		},
		{
			name: "booted with systemd",
			files: map[string]*mock.MockFileData{
				"/sbin/init":           {},
				"/lib/systemd/systemd": {},
				"/run/systemd/system":  {StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}},
			},
			expected: "systemd Service Manager",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn, err := mock.New(0, &inventory.Asset{
				Platform: &inventory.Platform{
					Name:    "mx",
					Version: "23.2",
					Family:  []string{"debian", "linux", "unix", "os"},
				},
			}, mock.WithData(&mock.TomlData{Files: test.files}))
			require.NoError(t, err)

			mm, err := services.ResolveManager(conn)
			require.NoError(t, err)
			assert.Equal(t, test.expected, mm.Name())
		})
	}
}

func TestManagerZorin(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "zorin",
			Version: "16",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Zorin Linux")
}

func TestManagerFlatcar(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "flatcar",
			Version: "4459.0.0",
			Family:  []string{"linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Flatcar Linux")
}

func TestManagerNobara(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "nobara",
			Version: "4459.0.0",
			Family:  []string{"redhat", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/sbin/init": {},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)

	_, ok := mm.(*services.SystemDServiceManager)
	assert.True(t, ok, "SystemDServiceManager used for Nobara Linux")
}

// Probing only /sbin/init put every systemd distro that ships no init binary on
// the noop manager, which answers with an empty service list instead of saying
// it could not look. Debian, Ubuntu, Fedora, openSUSE and Amazon Linux images
// all carry systemd unit files without /sbin/init, and AlmaLinux ships
// /sbin/init as a symlink to a systemd binary that is not in the image.
func TestResolveManagerFindsSystemdWithoutSbinInit(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "debian",
			Version: "12",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithPath("./testdata/systemd-units-no-sbin-init.toml"))
	require.NoError(t, err)

	osm, err := services.ResolveManager(mockConn)
	require.NoError(t, err)
	assert.NotEqual(t, "none", osm.Name(),
		"a target carrying systemd unit files has a service manager to read")
}

// Debian testing and sid carry "<codename>/sid" as their version, which is
// not a number: services and service() errored "unknown debian version".
func TestManagerDebianSid(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "debian",
			Version: "forky/sid",
			Family:  []string{"debian", "linux", "unix", "os"},
		},
	}, mock.WithData(&mock.TomlData{Files: map[string]*mock.MockFileData{
		"/lib/systemd/systemd": {Content: ""},
	}}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(conn)
	require.NoError(t, err)
	assert.Equal(t, "systemd Service Manager", mm.Name())
}

// Synthetic: the Windows service control manager matches names without
// regard to case, so `winrm` is the WinRM service and keeps its canonical
// name. systemd unit names are case-sensitive, so FindService must stay exact.
func TestFindWindowsServiceIgnoresCase(t *testing.T) {
	list := []*services.Service{
		{Name: "WinRM", Installed: true, Running: true},
		{Name: "RemoteRegistry", Installed: true},
	}

	svc, err := services.FindWindowsService(list, "winrm")
	require.NoError(t, err)
	assert.Equal(t, "WinRM", svc.Name)
	assert.True(t, svc.Running)

	svc, err = services.FindWindowsService(list, "REMOTEREGISTRY")
	require.NoError(t, err)
	assert.Equal(t, "RemoteRegistry", svc.Name)

	_, err = services.FindWindowsService(list, "sshd")
	assert.ErrorIs(t, err, services.ErrServiceNotFound)

	_, err = services.FindService([]*services.Service{{Name: "dbus"}}, "DBus")
	assert.ErrorIs(t, err, services.ErrServiceNotFound, "systemd unit names are case-sensitive")
}

func TestListFinder(t *testing.T) {
	// Synthetic: SMF services listed under their FMRIs.
	smf := []*services.Service{
		{Name: "svc:/network/ssh:default", Installed: true},
		{Name: "svc:/system/cron:default", Installed: true},
	}
	find := services.ListFinder(&services.SolarisSmfServiceManager{})
	require.NotNil(t, find)
	svc, err := find(smf, "ssh")
	require.NoError(t, err, "SMF resolves an abbreviation the way svcs does")
	assert.Equal(t, "svc:/network/ssh:default", svc.Name)

	find = services.ListFinder(&services.SysVServiceManager{})
	require.NotNil(t, find)
	sysv := []*services.Service{{Name: "sshd", Installed: true}}
	svc, err = find(sysv, "sshd.service")
	require.NoError(t, err)
	assert.Equal(t, "sshd", svc.Name)
	_, err = find(sysv, "nginx")
	assert.ErrorIs(t, err, services.ErrServiceNotFound)

	assert.Nil(t, services.ListFinder(&services.WindowsServiceManager{}), "Windows lookups search the list themselves")

	systemd := func(version *mock.Command) services.OSServiceManager {
		conn, err := mock.New(0, &inventory.Asset{
			Platform: &inventory.Platform{Name: "debian", Version: "12", Family: []string{"debian", "linux"}},
		}, mock.WithData(&mock.TomlData{
			Commands: map[string]*mock.Command{"systemctl show --property=Version": version},
			Files: map[string]*mock.MockFileData{
				"/sbin/init": {Path: "/sbin/init", StatData: mock.FileInfo{Mode: 0o755, Size: 1}},
			},
		}))
		require.NoError(t, err)
		osm, err := services.ResolveManager(conn)
		require.NoError(t, err)
		require.IsType(t, &services.SystemDServiceManager{}, osm)
		return osm
	}
	assert.Nil(t, services.ListFinder(systemd(&mock.Command{Stdout: "Version=252.30-1~deb12u2\n"})),
		"a running systemd looks one unit up with show")
	assert.NotNil(t, services.ListFinder(systemd(&mock.Command{
		Stderr:     "System has not been booted with systemd as init system (PID 1). Can't operate.\n",
		ExitStatus: 1,
	})), "without a running systemd, Get lists the unit files")
}

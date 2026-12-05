// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestManagerAlpineImage(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name: "alpine",
		},
	}, mock.WithPath("./testdata/alpine-image.toml"))
	require.NoError(t, err)

	mm, err := ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 2, len(serviceList))

	assert.Contains(t, serviceList, &Service{
		Name:      "agetty",
		Running:   false, // service will not run, since its a container image
		Enabled:   true,
		Installed: true,
		Type:      "openrc",
		Path:      "/etc/init.d/agetty",
	})

	assert.Contains(t, serviceList, &Service{
		Name:      "urandom",
		Running:   false,
		Enabled:   false,
		Installed: true,
		Type:      "openrc",
		Path:      "/etc/init.d/urandom",
	})
}

// A minimal Alpine container has no init system: no /etc/init.d, no
// /etc/runlevels, no rc-status. That is an empty service list, not an error.
func TestManagerAlpineContainerWithoutInit(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name: "alpine",
		},
	}, mock.WithPath("./testdata/alpine-container-no-init.toml"))
	require.NoError(t, err)

	mm, err := ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)
	assert.Empty(t, serviceList)
}

func TestManagerAlpineContainer(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name: "alpine",
		},
	}, mock.WithPath("./testdata/alpine-container.toml"))
	require.NoError(t, err)

	mm, err := ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 2, len(serviceList))

	assert.Contains(t, serviceList, &Service{
		Name:      "agetty",
		Running:   true, // here this service is actually running
		Enabled:   true,
		Installed: true,
		Type:      "openrc",
		Path:      "/etc/init.d/agetty",
	})

	assert.Contains(t, serviceList, &Service{
		Name:      "urandom",
		Running:   false,
		Enabled:   false,
		Installed: true,
		Type:      "openrc",
		Path:      "/etc/init.d/urandom",
	})
}

func TestManagerGentoo(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name: "gentoo",
		},
	}, mock.WithPath("./testdata/gentoo.toml"))
	require.NoError(t, err)

	mm, err := ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	assert.Equal(t, 2, len(serviceList))

	assert.Contains(t, serviceList, &Service{
		Name:      "agetty",
		Running:   true,
		Enabled:   true,
		Installed: true,
		Type:      "openrc",
		Path:      "/etc/init.d/agetty",
	})

	assert.Contains(t, serviceList, &Service{
		Name:      "sysstat",
		Running:   false,
		Enabled:   false,
		Installed: true,
		Type:      "openrc",
		Path:      "/etc/init.d/sysstat",
	})
}

// Measured: Alpine 3.24.4, OpenRC 0.63.2, 2026-12-05 (testdata/alpine-3.24-openrc.toml).
func TestManagerAlpineOpenRCState(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "alpine"},
	}, mock.WithPath("./testdata/alpine-3.24-openrc.toml"))
	require.NoError(t, err)

	mm, err := ResolveManager(mock)
	require.NoError(t, err)
	serviceList, err := mm.List()
	require.NoError(t, err)

	byName := map[string]*Service{}
	for _, s := range serviceList {
		byName[s.Name] = s
	}

	tests := []struct {
		name        string
		running     bool
		enabled     bool
		description string
	}{
		// supervise-daemon appends uptime and respawn count to the state
		{"g04sup", true, true, "g04 supervised fixture"},
		{"g04_under", true, true, "g04 underscore"},
		{"g04.dot", true, true, "g04 dotted"},
		{"g04crash", false, true, "g04 crash fixture"},
		{"sshd", true, true, "OpenBSD Secure Shell server"},
		{"devfs", true, true, "Set up the /dev directory"},
		// only in the shutdown runlevel: does not start at boot
		{"killprocs", false, false, "Kill all processes so we can unmount disks cleanly."},
		{"local", false, false, "Executes user programs in ${local_d_dir}"},
		// acpid sets name= but no description=
		{"acpid", true, true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := byName[tc.name]
			require.NotNil(t, s)
			assert.Equal(t, tc.running, s.Running, "running")
			assert.Equal(t, tc.enabled, s.Enabled, "enabled")
			assert.Equal(t, tc.description, s.Description, "description")
		})
	}

	got, err := mm.Get("g04sup")
	require.NoError(t, err)
	assert.Equal(t, &Service{
		Name:        "g04sup",
		Description: "g04 supervised fixture",
		Running:     true,
		Enabled:     true,
		Installed:   true,
		Type:        "openrc",
		Path:        "/etc/init.d/g04sup",
	}, got)
}

func TestParseOpenRCServiceStatus(t *testing.T) {
	input := strings.Join([]string{
		// Measured: Alpine 3.24.4, OpenRC 0.63.2, 2026-12-05
		" sshd                                                              [  started  ]",
		" g04sup                                                [  started 00:00:05 (0) ]",
		" g04.dot                                                           [  started  ]",
		" g04_under                                                         [  started  ]",
		" g04crash                                                          [  crashed  ]",
		" net-online                                                        [  stopped  ]",
		// Measured: Alpine 3.24.4 `rc-status -a` runlevel headers carry no state
		"Runlevel: default",
		"Dynamic Runlevel: needed/wanted",
		// Synthetic: transitional and inactive states; no target showed these.
		" net.eth0                                                          [  inactive  ]",
		" agetty.ttyS0                                                      [  starting  ]",
		" chronyd                                                           [  stopping  ]",
	}, "\n")

	status, err := ParseOpenRCServiceStatus(strings.NewReader(input))
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{
		"sshd":         true,
		"g04sup":       true,
		"g04.dot":      true,
		"g04_under":    true,
		"g04crash":     false,
		"net-online":   false,
		"net.eth0":     false,
		"agetty.ttyS0": false,
		"chronyd":      false,
	}, status)
}

func TestDetermineOpenRcRunlevel(t *testing.T) {
	fs := afero.NewMemMapFs()
	for _, p := range []string{
		// Measured: Alpine 3.24.4, OpenRC 0.63.2, 2026-12-05
		"/etc/runlevels/sysinit/devfs",
		"/etc/runlevels/boot/acpid",
		"/etc/runlevels/default/sshd",
		"/etc/runlevels/shutdown/killprocs",
		"/etc/runlevels/shutdown/mount-ro",
		// Synthetic: `rc-update -s add office default` stacks the office
		// runlevel into default; lab is a custom runlevel nothing switches to.
		"/etc/runlevels/office/cupsd",
		"/etc/runlevels/default/office/.keep",
		"/etc/runlevels/lab/labd",
	} {
		require.NoError(t, afero.WriteFile(fs, p, nil, 0o644))
	}
	require.NoError(t, fs.MkdirAll("/etc/runlevels/nonetwork", 0o755))

	enabled, err := determineOpenRcRunlevel(fs)
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{
		"devfs": true,
		"acpid": true,
		"sshd":  true,
		"cupsd": true,
	}, enabled)
}

func TestParseOpenRCDescription(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{
			// Measured: Alpine 3.24.4 /etc/init.d/sshd, 2026-12-05
			name:   "sshd",
			script: "#!/sbin/openrc-run\n\ndescription=\"OpenBSD Secure Shell server\"\ndescription_checkconfig=\"Verify configuration file\"\n",
			want:   "OpenBSD Secure Shell server",
		},
		{
			// Measured: Alpine 3.24.4 /etc/init.d/acpid, 2026-12-05
			name:   "no description",
			script: "#!/sbin/openrc-run\n\nname=\"busybox acpid\"\n",
			want:   "",
		},
		{
			// Synthetic: single quotes and an indented assignment.
			name:   "single quoted",
			script: "#!/sbin/openrc-run\n  description='Foo daemon'\n",
			want:   "Foo daemon",
		},
		{
			// Synthetic: only a command description, no service description.
			name:   "only description_reload",
			script: "#!/sbin/openrc-run\ndescription_reload=\"Reload configuration\"\n",
			want:   "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseOpenRCDescription(strings.NewReader(tc.script)))
		})
	}
}

func TestParseOpenRCDescriptionGrep(t *testing.T) {
	input := strings.Join([]string{
		// Measured: Alpine 3.24.4, `grep -H '^[[:space:]]*description=' /etc/init.d/*`, 2026-12-05
		`/etc/init.d/sshd:description="OpenBSD Secure Shell server"`,
		`/etc/init.d/local:description="Executes user programs in ${local_d_dir}"`,
		`/etc/init.d/g04.dot:description="g04 dotted"`,
		// Synthetic: a value containing a colon, and a script assigning twice
		// (the first wins, as in the file read); no target showed these.
		`/etc/init.d/foo:description="Foo: the daemon"`,
		`/etc/init.d/foo:description="overridden later"`,
	}, "\n")
	assert.Equal(t, map[string]string{
		"/etc/init.d/sshd":    "OpenBSD Secure Shell server",
		"/etc/init.d/local":   "Executes user programs in ${local_d_dir}",
		"/etc/init.d/g04.dot": "g04 dotted",
		"/etc/init.d/foo":     "Foo: the daemon",
	}, parseOpenRCDescriptionGrep(strings.NewReader(input)))
}

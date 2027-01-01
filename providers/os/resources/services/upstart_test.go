// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestParseUpstartServicesRunning(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "ubuntu",
			Family: []string{"linux", "ubuntu"},
		},
	}, mock.WithPath("./testdata/ubuntu1404.toml"))
	require.NoError(t, err)

	upstart := UpstartServiceManager{SysVServiceManager{conn: mock}}

	// iterate over services and check if they are running
	services, err := upstart.List()
	require.NoError(t, err)
	assert.Equal(t, 9, len(services), "detected the right amount of services")

	// Enabled comes from the runlevel links, which arrive through their own
	// find command. Nothing here asserted it, so when the fixture's key stopped
	// matching what sysv.go runs, the lookup returned nothing and every sysv
	// service reported Enabled=false with the count above still passing. A
	// disabled service is a real state, so "all false" has to be told from
	// "nothing was read" by asserting both.
	byName := map[string]*Service{}
	for _, s := range services {
		byName[s.Name] = s
	}

	// This fixture has no answer for the content of /etc/init. Nobody can say then
	// that a job is off.
	rsyslog := byName["rsyslog"]
	require.NotNil(t, rsyslog, "rsyslog is an upstart job in this fixture")
	assert.True(t, rsyslog.Enabled)

	ssh := byName["ssh"]
	require.NotNil(t, ssh, "ssh is a sysv service in this fixture")
	assert.True(t, ssh.Enabled, "ssh is linked into the multi-user runlevels")

	cron := byName["cron"]
	require.NotNil(t, cron, "cron is a sysv service in this fixture")
	assert.False(t, cron.Enabled, "cron is installed but linked into no runlevel")
}

// Measured: both fixtures come from real systems, see the comment in them. What is
// expected is what `initctl show-config` said about each job there. Upstart 0.6.5 has no
// show-config: there it is that this version ignores override files, and lists no job that
// has a "manual" stanza behind its "start on".
func TestUpstartEnabled(t *testing.T) {
	tests := []struct {
		fixture string
		enabled map[string]bool
	}{
		{"upstart-1.12-ubuntu1404", map[string]bool{
			"rsyslog":            true,
			"tty1":               true,
			"wait-for-state":     false, // only other jobs start it
			"a-normal":           true,
			"b-manual-last":      false,
			"c-manual-first":     true,
			"d-override-manual":  false,
			"e-override-start":   true,
			"f-commented":        false,
			"g-in-script":        false,
			"h-manual-in-script": true,
			"i-comment-after":    false,
			"j-two-lines":        true,
			"k-tabs":             true,
			"n-override-other":   true,
			"r-instance (eth0)":  true,
			"r-instance (a b)":   true,
			"sub/q-sub":          true,
			// show-config says the opposite until the job stops. At the next start it is off.
			"l-run-then-off": false,
		}},
		{"upstart-0.6-amzn1", map[string]bool{
			"rc":                true,
			"tty":               false, // only start-ttys starts it
			"start-ttys":        true,
			"a-normal":          true,
			"d-override-manual": true,
			"f-commented":       false,
			"g-in-script":       false,
			"i-comment-after":   true,
			"l-run-then-off":    true,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/"+tt.fixture+".toml"))
			require.NoError(t, err)

			services, err := (&UpstartServiceManager{SysVServiceManager{conn: conn}}).List()
			require.NoError(t, err)

			got := map[string]bool{}
			for _, s := range services {
				if _, ok := tt.enabled[s.Name]; ok {
					got[s.Name] = s.Enabled
				}
			}
			assert.Equal(t, tt.enabled, got)
		})
	}
}

// Synthetic: grep could not read one file; no target showed this.
func TestUpstartEnabledIncomplete(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
		"/sbin/initctl list": {Stdout: "off stop/waiting\nunknown stop/waiting\n"},
		upstartStanzasCmd:    {Stdout: "/etc/init/off.conf:start on x\n/etc/init/off.conf:manual\n", ExitStatus: 2},
	}}))
	require.NoError(t, err)

	services, err := (&UpstartServiceManager{SysVServiceManager{conn: conn}}).upstartservices()
	require.NoError(t, err)
	assert.False(t, services["off"].Enabled)
	assert.True(t, services["unknown"].Enabled, "nobody can say that it is off")
}

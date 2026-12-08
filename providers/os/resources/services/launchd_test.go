// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/services"
)

func servicesByName(list []*services.Service) map[string]*services.Service {
	res := map[string]*services.Service{}
	for _, s := range list {
		res[s.Name] = s
	}
	return res
}

// Measured: macOS 27.2 (26B123) VM, 2026-12-05 (testdata/macos.toml).
func TestParseLaunchdSystemDomain(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "macos",
			Family: []string{"unix", "darwin"},
		},
	}, mock.WithPath("./testdata/macos.toml"))
	require.NoError(t, err)
	c, err := mock.RunCommand("launchctl print system")
	require.NoError(t, err)

	list, err := services.ParseLaunchdSystemDomain(c.Stdout)
	require.NoError(t, err)
	assert.Len(t, list, 9)
	byName := servicesByName(list)

	// sshd is loaded on demand: launchd listens on port 22 and starts one
	// instance per connection, so the job itself has no PID.
	require.Contains(t, byName, "com.openssh.sshd")
	sshd := byName["com.openssh.sshd"]
	assert.True(t, sshd.Installed)
	assert.True(t, sshd.Enabled)
	assert.False(t, sshd.Running)
	assert.Equal(t, "launchd", sshd.Type)

	// a PID other than 0 means the job is running
	assert.True(t, byName["com.openssh.sshd.040792F6-2F2A-4E89-B90F-7B0BF08C43C9"].Running)
	assert.True(t, byName["com.apple.runningboardd"].Running)
	assert.False(t, byName["com.apple.uarphidd"].Running)

	// the PID column is the job's process, read by service.processes
	assert.Equal(t, int64(178), byName["com.apple.runningboardd"].Pid)
	assert.Equal(t, int64(71166), byName["com.openssh.sshd.040792F6-2F2A-4E89-B90F-7B0BF08C43C9"].Pid)
	assert.Equal(t, int64(0), sshd.Pid)
	assert.Equal(t, int64(0), byName["com.apple.uarphidd"].Pid)

	// jobs that exited non-zero or were killed are still listed
	assert.Contains(t, byName, "com.mqlaudit.exit123")
	assert.Contains(t, byName, "com.mqlaudit.sigterm")

	// the disabled services block names jobs that are not loaded
	assert.NotContains(t, byName, "com.apple.screensharing")
	assert.NotContains(t, byName, "com.apple.smbd")
}

// Measured: macOS 27.2.1 on Apple silicon hardware, 2026-12-05, `launchctl
// print system` as a normal user (excerpt). 139 of 447 entries carried a
// "(pe)" or "(jt)" marker in the status column, running jobs among them.
func TestParseLaunchdSystemDomainStatusMarkers(t *testing.T) {
	input := "system = {\n" +
		"\tservices = {\n" +
		"\t\t       0   (pe) \tcom.apple.lskdd\n" +
		"\t\t   77888   (jt) \tcom.apple.trustd\n" +
		"\t\t   47998   (pe) \tcom.apple.logd_helper\n" +
		"\t\t       0      - \tcom.apple.uarphidd\n" +
		"\t}\n" +
		"}\n"

	list, err := services.ParseLaunchdSystemDomain(strings.NewReader(input))
	require.NoError(t, err)
	byName := servicesByName(list)
	assert.Len(t, list, 4)
	require.Contains(t, byName, "com.apple.trustd")
	assert.True(t, byName["com.apple.trustd"].Running)
	require.Contains(t, byName, "com.apple.logd_helper")
	assert.True(t, byName["com.apple.logd_helper"].Running)
	require.Contains(t, byName, "com.apple.lskdd")
	assert.False(t, byName["com.apple.lskdd"].Running)
}

// Synthetic: lines shaped like service entries outside the services block;
// no target showed this.
func TestParseLaunchdSystemDomainReadsOnlyServicesBlock(t *testing.T) {
	input := "system = {\n" +
		"\tother = {\n\t\t       0      - \tcom.example.notaservice\n\t}\n\n" +
		"\tservices = {\n\t\t     178      - \tcom.example.running\r\n\t\t       0     -9 \tcom.example.killed\n\t}\n\n" +
		"\tlater = {\n\t\t       0      - \tcom.example.alsonot\n\t}\n" +
		"}\n"

	list, err := services.ParseLaunchdSystemDomain(strings.NewReader(input))
	require.NoError(t, err)
	byName := servicesByName(list)
	assert.Len(t, list, 2)
	require.Contains(t, byName, "com.example.running")
	assert.True(t, byName["com.example.running"].Running)
	require.Contains(t, byName, "com.example.killed")
	assert.False(t, byName["com.example.killed"].Running)
}

// Synthetic: output in another format, such as `launchctl list` from an
// older release; it must not read as "no services".
func TestParseLaunchdSystemDomainWithoutServicesBlock(t *testing.T) {
	_, err := services.ParseLaunchdSystemDomain(strings.NewReader("PID\tStatus\tLabel\n-\t0\tcom.apple.Finder\n"))
	assert.Error(t, err)
}

// Synthetic: launchctl refuses; the manager reports the error instead of an
// empty list.
func TestLaunchdManagerReportsFailedCommand(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "macos",
			Family: []string{"unix", "darwin"},
		},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"launchctl print system": {Stderr: "Could not find domain for system", ExitStatus: 113},
		},
	}))
	require.NoError(t, err)

	mm, err := services.ResolveManager(mock)
	require.NoError(t, err)
	_, err = mm.List()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Could not find domain")
}

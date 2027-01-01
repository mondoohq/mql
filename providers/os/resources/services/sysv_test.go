// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestParseSysvServices(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "amazonlinux",
			Family: []string{"linux"},
		},
	}, mock.WithPath("./testdata/amzn1.toml"))
	require.NoError(t, err)

	sysv := SysVServiceManager{conn: mock}
	services, err := sysv.services()
	require.NoError(t, err)
	assert.Equal(t, 4, len(services), "detected the right amount of services")
}

func TestParseSysvServicesRunlevel(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "amazonlinux",
			Family: []string{"linux"},
		},
	}, mock.WithPath("./testdata/amzn1.toml"))
	require.NoError(t, err)

	sysv := SysVServiceManager{conn: mock}
	level, err := sysv.serviceRunLevel()
	require.NoError(t, err)
	assert.Equal(t, 3, len(level), "detected the right amount of services")
	assert.Equal(t, 4, len(level["sshd"]))
}

func TestParseSysvServicesRunning(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "amazonlinux",
			Family: []string{"linux"},
		},
	}, mock.WithPath("./testdata/amzn1.toml"))
	require.NoError(t, err)

	sysv := SysVServiceManager{conn: mock}
	// iterate over services and check if they are running
	running, err := sysv.running([]string{"sshd", "ntpd", "acpid"})
	require.NoError(t, err)
	assert.Equal(t, 3, len(running), "detected the right amount of services")
	assert.Equal(t, false, running["acpid"])
	assert.Equal(t, true, running["sshd"])
}

func TestSysvServicesRunningQuotesNames(t *testing.T) {
	m, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
		"service sshd status":       {},
		"service 'my app;x' status": {},
	}}))
	require.NoError(t, err)
	conn := &recordingConnection{Connection: m}

	// Synthetic: names of files in /etc/init.d that a shell or service would
	// not take as one name.
	sysv := SysVServiceManager{conn: conn}
	running, err := sysv.running([]string{"sshd", "my app;x", "--status-all"})
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{"sshd": true, "my app;x": true, "--status-all": false}, running)
	assert.Equal(t, []string{"service sshd status", "service 'my app;x' status"}, conn.commands)
}

func TestSysvServicesRunningOutput(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "centos", Family: []string{"redhat", "linux"}}},
		mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
			// Measured: CentOS 6.10, 2026-12-31. sandbox exits 0 when it is stopped.
			"service sandbox status": {Stdout: "sandbox is stopped\n"},
			"service sshd status":    {Stdout: "openssh-daemon (pid  1372) is running...\n"},
			"service netfs status":   {},
			// Synthetic: a running service that lists a stopped part; no target
			// showed this.
			"service multi status": {Stdout: "multi is running\nhelper is stopped\n"},
		}}))
	require.NoError(t, err)

	running, err := (&SysVServiceManager{conn: conn}).running([]string{"sandbox", "sshd", "netfs", "multi"})
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{"sandbox": false, "sshd": true, "netfs": true, "multi": true}, running)
}

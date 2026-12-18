// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

// suseInstanceRuntime is openSUSE Leap 15.6 with MariaDB 10.11.15, the main
// service disabled and mariadb@sweep2 enabled but stopped. mariadb@.service
// starts `mysql-systemd-helper start %i`, which execs the server with
// --defaults-file=/etc/mysweep2.cnf.
// Measured: opensuse/leap:15.6 container, mariadb-10.11.15-150600.4.17.1, 2026-12-04.
func suseInstanceRuntime(t *testing.T, enabled ...string) *plugin.Runtime {
	t.Helper()
	files := map[string]*mock.MockFileData{
		"/usr/sbin/mariadbd": fileEntry("/usr/sbin/mariadbd", "ELF"),
		"/etc/my.cnf": fileEntry("/etc/my.cnf", "[client]\n[mysqld]\nbind-address    = 127.0.0.1\n"+
			"log-error       = /var/log/mysql/mysqld.log\nsecure_file_priv = /var/lib/mysql-files\nserver-id\t= 1\n"),
		"/etc/mysweep2.cnf": fileEntry("/etc/mysweep2.cnf", "[mysqld]\nbind-address = 0.0.0.0\nlocal-infile = 1\n"),
		"/usr/lib/systemd/system/mariadb.service": fileEntry("/usr/lib/systemd/system/mariadb.service",
			"[Service]\nExecStart=/usr/lib/mysql/mysql-systemd-helper     start\nType=notify\nUser=mysql\n"),
		"/usr/lib/systemd/system/mariadb@.service": fileEntry("/usr/lib/systemd/system/mariadb@.service",
			"[Service]\nExecStartPre=/usr/lib/mysql/mysql-systemd-helper  install %i\n"+
				"ExecStart=/usr/lib/mysql/mysql-systemd-helper     start   %i\nType=notify\nUser=mysql\n"),
		"/etc/systemd/system":                         dirEntry("/etc/systemd/system"),
		"/etc/systemd/system/multi-user.target.wants": dirEntry("/etc/systemd/system/multi-user.target.wants"),
	}
	for _, unit := range enabled {
		p := "/etc/systemd/system/multi-user.target.wants/" + unit
		files[p] = fileEntry(p, "")
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "opensuse-leap", Family: []string{"suse", "linux", "unix"}}},
		mock.WithData(&mock.TomlData{
			Files: files,
			Commands: map[string]*mock.Command{
				"mariadbd --version": {Stdout: "mariadbd  Ver 10.11.15-MariaDB for Linux on aarch64 (MariaDB package)\n"},
			},
		}))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// An enabled instance whose server is stopped is what starts at boot, so its
// defaults file is the configuration, not /etc/my.cnf of the disabled main
// service. Live, the fixed build reported file.path "/etc/mysweep2.cnf",
// bindAddress ["0.0.0.0"] and localInfile true on this container.
func TestMariadbConf_EnabledStoppedInstance(t *testing.T) {
	raw, err := CreateResource(suseInstanceRuntime(t, "mariadb@sweep2.service"), "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)

	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/etc/mysweep2.cnf", file.Data.Path.Data)

	bind := conf.GetBindAddress()
	require.NoError(t, bind.Error)
	assert.Equal(t, []any{"0.0.0.0"}, bind.Data)

	infile := conf.GetLocalInfile()
	require.NoError(t, infile.Error)
	assert.True(t, infile.Data)
}

// With the main service enabled as well, the main service still wins, as
// before instances were read.
// Synthetic: both enabled at once; no target showed this.
func TestMariadbConf_EnabledMainServiceWinsOverInstance(t *testing.T) {
	raw, err := CreateResource(suseInstanceRuntime(t, "mariadb.service", "mariadb@sweep2.service"), "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)

	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/etc/my.cnf", file.Data.Path.Data)
}

// The stock SUSE /etc/my.cnf sets none of socket, datadir and pid_file, and
// the server then uses its built-in defaults (`mariadbd --no-defaults
// --verbose --help`: /run/mysql/mysql.sock, /var/lib/mysql/,
// /var/lib/mysql/<hostname>.pid). An empty string would read as an
// explicitly empty option, so the fields are null.
// Measured: opensuse/leap:15.6 container, mariadb-10.11.15-150600.4.17.1, 2026-12-04.
func TestMariadbConf_UnsetPathsAreNull(t *testing.T) {
	raw, err := CreateResource(suseInstanceRuntime(t), "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)

	for _, tc := range []struct {
		name string
		get  func() *plugin.TValue[string]
	}{
		{"socket", conf.GetSocket},
		{"datadir", conf.GetDatadir},
		{"pidFile", conf.GetPidFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := tc.get()
			require.NoError(t, v.Error)
			assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, v.State)
		})
	}
}

// Synthetic: a file that sets all three, one of them explicitly empty; no
// target showed this.
func TestMariadbConf_SetPathsAreRead(t *testing.T) {
	runtime := mariadbSweepRuntime(t,
		"mysqld  Ver 10.3.39-MariaDB-0ubuntu0.20.04.2-log for debian-linux-gnu on x86_64 (Ubuntu 20.04)",
		"[mysqld]\nsocket = /run/mysqld/custom.sock\ndatadir = /srv/mysql\npid-file =\n")
	raw, err := CreateResource(runtime, "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)

	socket := conf.GetSocket()
	require.NoError(t, socket.Error)
	assert.Equal(t, "/run/mysqld/custom.sock", socket.Data)

	datadir := conf.GetDatadir()
	require.NoError(t, datadir.Error)
	assert.Equal(t, "/srv/mysql", datadir.Data)

	pid := conf.GetPidFile()
	require.NoError(t, pid.Error)
	assert.Equal(t, plugin.StateIsSet, pid.State, "an explicitly empty option is not null")
	assert.Equal(t, "", pid.Data)
}

// Synthetic: on a host whose only server is MySQL, mariadb.conf reports
// neither MariaDB's defaults nor the per-user files MySQL reads.
func TestMariadbConf_IsNullWhenMariadbIsAbsent(t *testing.T) {
	raw, err := CreateResource(userOptionFilesRuntime(t, "/usr/sbin/mysqld"), "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)

	assert.Nil(t, conf.GetFile().Data)
	assert.True(t, conf.GetPort().IsNull(), "port must be null, not 3306")
	assert.True(t, conf.GetSkipNetworking().IsNull())
	assert.True(t, conf.GetUserFiles().IsNull())
}

// Synthetic: with a MariaDB server binary and no option file of its own,
// the per-user files are MariaDB's to read and are listed.
func TestMariadbConf_UserFilesListedWhenMariadbIsInstalled(t *testing.T) {
	raw, err := CreateResource(userOptionFilesRuntime(t, "/usr/sbin/mariadbd"), "mariadb.conf", nil)
	require.NoError(t, err)
	userFiles := raw.(*mqlMariadbConf).GetUserFiles()
	require.NoError(t, userFiles.Error)
	paths := []string{}
	for _, entry := range userFiles.Data {
		paths = append(paths, entry.(*mqlMariadbConfUserOptionFile).File.Data.Path.Data)
	}
	assert.ElementsMatch(t, []string{"/root/.my.cnf", "/home/alice/.my.cnf"}, paths)
}

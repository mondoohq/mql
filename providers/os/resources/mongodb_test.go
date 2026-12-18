// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/serverlaunch"
	"go.mondoo.com/mql/utils/syncx"
)

// rpmMongodUnit is the [Service] section of mongod.service from MongoDB's rpm
// packages (mongodb-org-server 8.0 on SLES 15).
const rpmMongodUnit = `[Service]
User=mongod
Group=mongod
Environment="OPTIONS=-f /etc/mongod.conf"
Environment="MONGODB_CONFIG_OVERRIDE_NOFORK=1"
Environment="GLIBC_TUNABLES=glibc.pthread.rseq=0"
EnvironmentFile=-/etc/sysconfig/mongod
ExecStart=/usr/bin/mongod $OPTIONS
RuntimeDirectory=mongodb
`

// debMongodUnit is the [Service] section of mongod.service from MongoDB's deb
// packages.
const debMongodUnit = `[Service]
User=mongodb
Group=mongodb
EnvironmentFile=-/etc/default/mongod
Environment="MONGODB_CONFIG_OVERRIDE_NOFORK=1"
ExecStart=/usr/bin/mongod --config /etc/mongod.conf
RuntimeDirectory=mongodb
`

func TestMongodConfigPath(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name: "rpm unit relocated through /etc/sysconfig/mongod, stopped",
			files: map[string]string{
				"/usr/lib/systemd/system/mongod.service": rpmMongodUnit,
				"/etc/sysconfig/mongod":                  `OPTIONS="-f /etc/mongod-alt.conf"` + "\n",
			},
			want: "/etc/mongod-alt.conf",
		},
		{
			name: "rpm unit without a sysconfig file",
			files: map[string]string{
				"/usr/lib/systemd/system/mongod.service": rpmMongodUnit,
			},
			want: "/etc/mongod.conf",
		},
		{
			// /etc/sysconfig/mongod was edited after mongod started, so the
			// running process is the one to believe
			name: "running process wins over the unit",
			files: map[string]string{
				"/usr/lib/systemd/system/mongod.service":                  rpmMongodUnit,
				"/sys/fs/cgroup/system.slice/mongod.service/cgroup.procs": "21279\n",
				"/proc/21279/cmdline":                                     "/usr/bin/mongod\x00-f\x00/etc/mongod-alt.conf\x00",
			},
			want: "/etc/mongod-alt.conf",
		},
		{
			name: "a pid that is not mongod falls back to the unit",
			files: map[string]string{
				"/usr/lib/systemd/system/mongod.service":                  rpmMongodUnit,
				"/etc/sysconfig/mongod":                                   `OPTIONS="-f /etc/mongod-alt.conf"` + "\n",
				"/sys/fs/cgroup/system.slice/mongod.service/cgroup.procs": "4242\n",
				"/proc/4242/cmdline":                                      "/usr/bin/numactl\x00--interleave=all\x00",
			},
			want: "/etc/mongod-alt.conf",
		},
		{
			name: "deb unit",
			files: map[string]string{
				"/lib/systemd/system/mongod.service": debMongodUnit,
			},
			want: "/etc/mongod.conf",
		},
		{
			name:  "no mongod service",
			files: map[string]string{"/etc/mongod.conf": "net:\n  port: 27017\n"},
			want:  "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			afs := &afero.Afero{Fs: afero.NewMemMapFs()}
			for p, content := range tt.files {
				require.NoError(t, afs.WriteFile(p, []byte(content), 0o644))
			}
			got, _, err := mongodConfigPath(afs, nil)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// Debian 12, mongod.service stopped and a mongod started by hand with
// `mongod -f /etc/mongod-manual.conf --fork` (bindIpAll, no auth). The server
// listening on 0.0.0.0:27017 is that process; the unit's /etc/mongod.conf
// (127.0.0.1, authorization enabled) describes nothing that runs.
func TestMongodConfigPathProcessOutsideTheUnit(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.WriteFile("/lib/systemd/system/mongod.service", []byte(debMongodUnit), 0o644))
	got, _, err := mongodConfigPath(afs, []serverLaunch{
		{Pid: 3141, Argv: []string{"/usr/bin/mongod", "-f", "/etc/mongod-manual.conf", "--fork", "--logpath", "/tmp/mdb/log"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "/etc/mongod-manual.conf", got)
}

// The service's own process still wins over another mongod on the host.
func TestMongodConfigPathServiceBeatsOtherProcesses(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for p, content := range map[string]string{
		"/lib/systemd/system/mongod.service":                      debMongodUnit,
		"/sys/fs/cgroup/system.slice/mongod.service/cgroup.procs": "21279\n",
		"/proc/21279/cmdline":                                     "/usr/bin/mongod\x00--config\x00/etc/mongod-alt.conf\x00",
	} {
		require.NoError(t, afs.WriteFile(p, []byte(content), 0o644))
	}
	got, _, err := mongodConfigPath(afs, []serverLaunch{
		{Pid: 3141, Argv: []string{"/usr/bin/mongod", "-f", "/etc/mongod-manual.conf"}},
		{Pid: 21279, Argv: []string{"/usr/bin/mongod", "--config", "/etc/mongod-alt.conf"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "/etc/mongod-alt.conf", got)
}

// /proc mounted with hidepid=2: a non-root scan reads the service's pid from
// its cgroup but not the process's command line. Debian 12 then reported the
// unit's /etc/mongod.conf for a server running /etc/mongod-alt.conf. That is a
// refusal, not a server that does not exist.
func TestMongodConfigPathHiddenProcessIsARefusal(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for p, content := range map[string]string{
		"/lib/systemd/system/mongod.service":                      debMongodUnit,
		"/sys/fs/cgroup/system.slice/mongod.service/cgroup.procs": "21279\n",
		"/proc/mounts": "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=2 0 0\n",
	} {
		require.NoError(t, afs.WriteFile(p, []byte(content), 0o644))
	}
	got, _, err := mongodConfigPath(afs, nil)
	require.Error(t, err)
	assert.Equal(t, "/etc/mongod.conf", got, "the unit's file is still what v13 reported")
	assert.True(t, errors.Is(err, fs.ErrNotExist), "the refused read is reported: %v", err)

	// Without hidepid the same missing pid is a process that has exited.
	require.NoError(t, afs.WriteFile("/proc/mounts", []byte("proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"), 0o644))
	got, _, err = mongodConfigPath(afs, nil)
	require.NoError(t, err)
	assert.Equal(t, "/etc/mongod.conf", got)
}

func TestProcMountHidesPids(t *testing.T) {
	for opts, want := range map[string]bool{
		"rw,nosuid,nodev,noexec,relatime":                   false,
		"rw,nosuid,nodev,noexec,relatime,hidepid=0":         false,
		"rw,nosuid,nodev,noexec,relatime,hidepid=1":         true,
		"rw,nosuid,nodev,noexec,relatime,hidepid=2":         true,
		"rw,nosuid,nodev,noexec,relatime,hidepid=invisible": true,
		"rw,relatime,gid=1001,hidepid=noaccess":             true,
		"rw,relatime,hidepid=off":                           false,
	} {
		mounts := "sysfs /sys sysfs rw 0 0\nproc /proc proc " + opts + " 0 0\n"
		assert.Equal(t, want, procMountHidesPids(mounts), opts)
	}
	assert.False(t, procMountHidesPids("proc /mnt/chroot/proc proc rw,hidepid=2 0 0\n"), "only /proc counts")
}

// The command line that names the file comes back with it, so its other
// options can override the file: RHEL 9 with
// OPTIONS="-f /etc/mongod.conf --bind_ip_all --port 27018".
func TestMongodConfigPathReturnsTheCommandLine(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for p, content := range map[string]string{
		"/usr/lib/systemd/system/mongod.service": rpmMongodUnit,
		"/etc/sysconfig/mongod":                  `OPTIONS="-f /etc/mongod.conf --bind_ip_all --port 27018"` + "\n",
	} {
		require.NoError(t, afs.WriteFile(p, []byte(content), 0o644))
	}
	got, argv, err := mongodConfigPath(afs, nil)
	require.NoError(t, err)
	assert.Equal(t, "/etc/mongod.conf", got)
	assert.Equal(t, []string{"-f", "/etc/mongod.conf", "--bind_ip_all", "--port", "27018"}, argv)
}

// newMongodbConfRuntime serves data through a mock Ubuntu connection, its
// filesystem wrapped by wrap when it is set.
func newMongodbConfRuntime(t *testing.T, data *mock.TomlData, wrap func(afero.Fs) afero.Fs) *plugin.Runtime {
	t.Helper()
	mc, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"ubuntu", "debian", "linux", "unix", "os"}},
	}, mock.WithData(data))
	require.NoError(t, err)
	var conn shared.Connection = mc
	if wrap != nil {
		conn = &fsWrapConn{Connection: mc, fs: wrap(mc.FileSystem())}
	}
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// newMongodbConf creates mongodb.conf, at path when it is not empty.
func newMongodbConf(t *testing.T, runtime *plugin.Runtime, path string) *mqlMongodbConf {
	t.Helper()
	args := map[string]*llx.RawData{}
	if path != "" {
		args["path"] = llx.StringData(path)
	}
	raw, err := NewResource(runtime, "mongodb.conf", args)
	require.NoError(t, err)
	return raw.(*mqlMongodbConf)
}

func isSetNull(state plugin.State) bool {
	return state&plugin.StateIsSet != 0 && state&plugin.StateIsNull != 0
}

// Measured: ubuntu:24.04 (Ubuntu 24.04.5 LTS), 2026-12-04, MongoDB not
// installed: no configuration file and no mongod process. os provider
// 14.55.1 reported javascriptEnabled and enableLocalhostAuthBypass true.
func TestMongodbConfNoConfiguration(t *testing.T) {
	for _, structured := range []bool{false, true} {
		withStructuredErrors(t, structured)
		c := newMongodbConf(t, newMongodbConfRuntime(t, &mock.TomlData{}, nil), "")

		file := c.GetFile()
		require.NoError(t, file.Error)
		assert.True(t, isSetNull(file.State), "file is null")

		params := c.GetParams()
		require.NoError(t, params.Error)
		assert.True(t, isSetNull(params.State), "params is null, not {}")

		for name, state := range map[string]func() plugin.State{
			"javascriptEnabled": func() plugin.State { v := c.GetJavascriptEnabled(); require.NoError(t, v.Error); return v.State },
			"enableLocalhostAuthBypass": func() plugin.State {
				v := c.GetEnableLocalhostAuthBypass()
				require.NoError(t, v.Error)
				return v.State
			},
			"redactClientLogData":  func() plugin.State { v := c.GetRedactClientLogData(); require.NoError(t, v.Error); return v.State },
			"authorization":        func() plugin.State { v := c.GetAuthorization(); require.NoError(t, v.Error); return v.State },
			"port":                 func() plugin.State { v := c.GetPort(); require.NoError(t, v.Error); return v.State },
			"setParameters":        func() plugin.State { v := c.GetSetParameters(); require.NoError(t, v.Error); return v.State },
			"tlsDisabledProtocols": func() plugin.State { v := c.GetTlsDisabledProtocols(); require.NoError(t, v.Error); return v.State },
			"certificate":          func() plugin.State { v := c.GetCertificate(); require.NoError(t, v.Error); return v.State },
		} {
			assert.True(t, isSetNull(state()), "%s is null (structured errors %v)", name, structured)
		}
	}
}

// Measured: mongo:8.0-noble (Ubuntu 24.04.5, mongod 8.0.38), 2026-12-04.
// The image ships no mongod.conf (only /etc/mongod.conf.orig) and runs
// `mongod --bind_ip_all` as pid 1, so the server runs on its defaults and its
// command line.
func TestMongodbConfRunningWithoutConfiguration(t *testing.T) {
	c := newMongodbConf(t, newMongodbConfRuntime(t, &mock.TomlData{
		Commands: map[string]*mock.Command{"pgrep -x 'mongod'": {Stdout: "1\n"}},
		Files: map[string]*mock.MockFileData{
			"/proc/1/cmdline":       fileEntry("/proc/1/cmdline", "mongod\x00--bind_ip_all\x00"),
			"/etc/mongod.conf.orig": fileEntry("/etc/mongod.conf.orig", "net:\n  bindIp: 127.0.0.1\n"),
		},
	}, nil), "")

	assert.True(t, isSetNull(c.GetFile().State), "no file is read")
	params := c.GetParams()
	require.NoError(t, params.Error)
	assert.False(t, isSetNull(params.State))
	assert.Equal(t, map[string]any{"net": map[string]any{"bindIpAll": true}}, params.Data)

	bindIpAll := c.GetBindIpAll()
	require.NoError(t, bindIpAll.Error)
	assert.True(t, bindIpAll.Data, "--bind_ip_all")
	js := c.GetJavascriptEnabled()
	require.NoError(t, js.Error)
	assert.True(t, js.Data, "the server default applies")
	port := c.GetPort()
	require.NoError(t, port.Error)
	assert.Equal(t, int64(27017), port.Data)
}

// Synthetic: mongodWithoutConfig skips processes that are not mongod and a
// mongod that names a file.
func TestMongodWithoutConfig(t *testing.T) {
	python := serverLaunch{Pid: 10, Argv: []string{"/usr/bin/python3", "mongod"}}
	named := serverLaunch{Pid: 11, Argv: []string{"/usr/bin/mongod", "-f", "/etc/mongod.conf"}}
	bare := serverLaunch{Pid: 12, Argv: []string{"/usr/bin/mongod", "--port", "27018"}}

	argv, ok := mongodWithoutConfig([]serverLaunch{python, named})
	assert.False(t, ok)
	assert.Nil(t, argv)

	argv, ok = mongodWithoutConfig([]serverLaunch{python, named, bare})
	assert.True(t, ok)
	assert.Equal(t, []string{"--port", "27018"}, argv)
}

// Synthetic: a host whose /proc has no command lines and no pgrep (AIX)
// lists mongod with ps. Fails if runningMongods walks /proc instead.
func TestRunningMongodsWithoutProcfs(t *testing.T) {
	rt := aixRuntime(t, map[string]string{"/opt/freeware/bin/mongod": ""}, nil, map[string]string{
		serverlaunch.PsCommand: "       1        0 /etc/init\n  4000        1 /opt/freeware/bin/mongod -f /etc/mongod-alt.conf\n",
		"ps -o uid= -p 4000":   "    0\n",
	})
	afs := &afero.Afero{Fs: rt.Connection.(shared.Connection).FileSystem()}
	got := runningMongods(rt, afs)
	require.Len(t, got, 1)
	assert.Equal(t, []string{"/opt/freeware/bin/mongod", "-f", "/etc/mongod-alt.conf"}, got[0].Argv)
}

// Synthetic: an explicit path with no file names the path, NotFound under
// structured errors. main reported params {} and the server defaults.
func TestMongodbConfExplicitPathMissing(t *testing.T) {
	const path = "/etc/does-not-exist.conf"
	for _, structured := range []bool{false, true} {
		withStructuredErrors(t, structured)
		c := newMongodbConf(t, newMongodbConfRuntime(t, &mock.TomlData{}, nil), path)

		params := c.GetParams()
		require.Error(t, params.Error)
		assert.Contains(t, params.Error.Error(), "mongodb configuration file "+path+" does not exist")
		assert.Equal(t, structured, errors.Is(params.Error, llx.ErrNotFound), "NotFound only with structured errors")

		js := c.GetJavascriptEnabled()
		assert.Equal(t, params.Error, js.Error, "settings carry the error, not a default")
	}
}

// Synthetic: an existing empty file is a configuration that sets nothing, so
// mongod applies its defaults.
func TestMongodbConfEmptyFile(t *testing.T) {
	c := newMongodbConf(t, newMongodbConfRuntime(t, &mock.TomlData{
		Files: map[string]*mock.MockFileData{"/etc/mongod.conf": fileEntry("/etc/mongod.conf", "")},
	}, nil), "")

	assert.Equal(t, "/etc/mongod.conf", c.GetFile().Data.Path.Data)
	params := c.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, map[string]any{}, params.Data)
	assert.False(t, isSetNull(params.State))

	js := c.GetJavascriptEnabled()
	require.NoError(t, js.Error)
	assert.True(t, js.Data)
	bypass := c.GetEnableLocalhostAuthBypass()
	require.NoError(t, bypass.Error)
	assert.True(t, bypass.Data)
	port := c.GetPort()
	require.NoError(t, port.Error)
	assert.Equal(t, int64(27017), port.Data)
}

// Synthetic: settings a file sets win over the defaults, found by the default
// search and through an explicit path.
func TestMongodbConfFile(t *testing.T) {
	const conf = "net:\n  port: 27018\nsecurity:\n  authorization: enabled\n  javascriptEnabled: false\n"
	for _, path := range []string{"", "/etc/mongod.conf"} {
		c := newMongodbConf(t, newMongodbConfRuntime(t, &mock.TomlData{
			Files: map[string]*mock.MockFileData{"/etc/mongod.conf": fileEntry("/etc/mongod.conf", conf)},
		}, nil), path)

		js := c.GetJavascriptEnabled()
		require.NoError(t, js.Error)
		assert.False(t, js.Data)
		auth := c.GetAuthorization()
		require.NoError(t, auth.Error)
		assert.Equal(t, "enabled", auth.Data)
		port := c.GetPort()
		require.NoError(t, port.Error)
		assert.Equal(t, int64(27018), port.Data)
		bypass := c.GetEnableLocalhostAuthBypass()
		require.NoError(t, bypass.Error)
		assert.True(t, bypass.Data, "left out of the file, so the default")
	}
}

// Synthetic: a file that stats but cannot be read (0600 mongodb, scanned as
// another user) is a refusal in both modes, Forbidden.
func TestMongodbConfUnreadableFile(t *testing.T) {
	deny := func(fs afero.Fs) afero.Fs {
		return &unlistableFs{Fs: fs, denied: map[string]bool{"/etc/mongod.conf": true}}
	}
	for _, structured := range []bool{false, true} {
		withStructuredErrors(t, structured)
		c := newMongodbConf(t, newMongodbConfRuntime(t, &mock.TomlData{
			Files: map[string]*mock.MockFileData{"/etc/mongod.conf": fileEntry("/etc/mongod.conf", "security:\n  javascriptEnabled: false\n")},
		}, deny), "")

		params := c.GetParams()
		require.Error(t, params.Error)
		assert.True(t, errors.Is(params.Error, llx.ErrForbidden), "%v", params.Error)
		js := c.GetJavascriptEnabled()
		assert.Error(t, js.Error, "no default for a file that was not read")
	}
}

// Synthetic: a file in a directory the scan cannot search does not even
// stat. With structured errors that is Forbidden; without them v13 read it as
// an empty file.
func TestMongodbConfFileThatCannotBeStatted(t *testing.T) {
	const path = "/etc/mongo/mongod.conf"
	data := &mock.TomlData{
		Files: map[string]*mock.MockFileData{path: fileEntry(path, "security:\n  javascriptEnabled: false\n")},
	}

	withStructuredErrors(t, true)
	c := newMongodbConf(t, newDeniedDirRuntime(t, data, "/etc/mongo"), path)
	params := c.GetParams()
	require.Error(t, params.Error)
	assert.True(t, errors.Is(params.Error, llx.ErrForbidden), "%v", params.Error)

	withStructuredErrors(t, false)
	c = newMongodbConf(t, newDeniedDirRuntime(t, data, "/etc/mongo"), path)
	params = c.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, map[string]any{}, params.Data)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	maps0 "maps"
	"os"
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/tar"
	"go.mondoo.com/mql/providers/os/resources/serverlaunch"
	"go.mondoo.com/mql/utils/syncx"
)

// /proc of the official haproxy image started with
// `docker run haproxy haproxy -f /opt/alt.cfg`: its docker-entrypoint.sh
// adds -W -db, so pid 1 is the master and pid 8 its worker, and -db means
// no pid file is written.
var haproxyImageProc = map[string]string{
	"/proc/1/cmdline":  "haproxy\x00-W\x00-db\x00-f\x00/opt/alt.cfg\x00",
	"/proc/1/stat":     "1 (haproxy) S 0 1 1 0 -1 4194560 4398 0 0 0 2 5 0 0 20 0 1 0 2444339 115486720 5400",
	"/proc/8/cmdline":  "haproxy\x00-W\x00-db\x00-f\x00/opt/alt.cfg\x00",
	"/proc/8/stat":     "8 (haproxy) S 1 1 1 0 -1 4194624 3621 0 0 0 2 5 0 0 20 0 14 0 2444354 1029615616 7094",
	"/proc/22/cmdline": "sh\x00-c\x00sleep 1\x00",
	"/proc/22/stat":    "22 (sh) S 0 22 22 0 -1 4194560 938 155 0 0 1 1 0 0 20 0 1 0 2444598 2473984 361",
}

const haproxyAltCfg = "global\n    maxconn 999\n"

// haproxyDecoyCfg sits at the default path but is not what haproxy loads.
const haproxyDecoyCfg = "global\n    maxconn 512\n"

type launchTestConn struct {
	*mock.Connection
	image *tar.ImageConfig
}

func (c *launchTestConn) LaunchConfig() *tar.ImageConfig { return c.image }

func newLaunchRuntime(t *testing.T, files map[string]string, commands map[string]*mock.Command, image *tar.ImageConfig) *plugin.Runtime {
	t.Helper()
	mockFiles := map[string]*mock.MockFileData{}
	for p, content := range files {
		mockFiles[p] = &mock.MockFileData{Path: p, Content: content}
		// the mock lists a directory only when it has an entry of its own
		for dir := path.Dir(p); dir != "/" && mockFiles[dir] == nil; dir = path.Dir(dir) {
			mockFiles[dir] = &mock.MockFileData{Path: dir, StatData: mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755}}
		}
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix"}}},
		mock.WithData(&mock.TomlData{Files: mockFiles, Commands: commands}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	if image != nil {
		rt.Connection = &launchTestConn{Connection: conn, image: image}
	} else {
		rt.Connection = conn
	}
	return rt
}

func mergeFiles(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		maps0.Copy(out, m)
	}
	return out
}

// pgrepMissing is what a shell answers for pgrep in an image without procps.
func pgrepMissing(names string) map[string]*mock.Command {
	return map[string]*mock.Command{
		"pgrep -x '" + names + "'": {Stderr: "sh: 1: pgrep: not found", ExitStatus: 127},
	}
}

func TestFindServerLaunches(t *testing.T) {
	t.Run("pgrep missing: every /proc entry is read and the master wins", func(t *testing.T) {
		rt := newLaunchRuntime(t, haproxyImageProc, pgrepMissing("haproxy"), nil)
		got := findServerLaunches(rt, haproxyLaunch)
		require.Len(t, got, 1)
		assert.Equal(t, serverLaunchProcess, got[0].Source)
		assert.Equal(t, 1, got[0].Pid)
		assert.Equal(t, []string{"haproxy", "-W", "-db", "-f", "/opt/alt.cfg"}, got[0].Argv)
	})

	t.Run("pgrep narrows the processes read", func(t *testing.T) {
		files := mergeFiles(haproxyImageProc, map[string]string{
			// not listed by pgrep, so never read
			"/proc/300/cmdline": "haproxy\x00-f\x00/etc/other.cfg\x00",
			"/proc/300/stat":    "300 (haproxy) S 0 300 300 0 -1",
		})
		rt := newLaunchRuntime(t, files, map[string]*mock.Command{
			"pgrep -x 'haproxy'": {Stdout: "1\n8\n"},
		}, nil)
		got := findServerLaunches(rt, haproxyLaunch)
		require.Len(t, got, 1)
		assert.Equal(t, 1, got[0].Pid)
	})

	t.Run("pgrep finding nothing is an answer: /proc is not read", func(t *testing.T) {
		rt := newLaunchRuntime(t, haproxyImageProc, map[string]*mock.Command{
			"pgrep -x 'haproxy'": {ExitStatus: 1},
		}, nil)
		assert.Empty(t, findServerLaunches(rt, haproxyLaunch))
	})

	t.Run("environment of the master", func(t *testing.T) {
		files := map[string]string{
			"/proc/1/cmdline": "/bin/ollama\x00serve\x00",
			"/proc/1/stat":    "1 (ollama) S 0 1 1 0 -1",
			"/proc/1/environ": "PATH=/usr/local/sbin:/usr/local/bin\x00OLLAMA_HOST=0.0.0.0:11434\x00OLLAMA_ORIGINS=*\x00",
		}
		rt := newLaunchRuntime(t, files, pgrepMissing("ollama"), nil)
		got := findServerLaunches(rt, serverLaunchSpec{Names: []string{"ollama"}, Env: true})
		require.Len(t, got, 1)
		assert.NoError(t, got[0].EnvErr)
		assert.Equal(t, "*", got[0].Env["OLLAMA_ORIGINS"])
		assert.Equal(t, "0.0.0.0:11434", got[0].Env["OLLAMA_HOST"])
	})

	t.Run("an unreadable environment is reported, not empty", func(t *testing.T) {
		files := map[string]string{
			"/proc/1/cmdline": "/bin/ollama\x00serve\x00",
			"/proc/1/stat":    "1 (ollama) S 0 1 1 0 -1",
		}
		rt := newLaunchRuntime(t, files, pgrepMissing("ollama"), nil)
		got := findServerLaunches(rt, serverLaunchSpec{Names: []string{"ollama"}, Env: true})
		require.Len(t, got, 1)
		assert.Error(t, got[0].EnvErr)
		assert.Nil(t, got[0].Env)
	})

	t.Run("image configuration when no process runs", func(t *testing.T) {
		// haproxy:latest's configuration
		image := &tar.ImageConfig{
			Entrypoint: []string{"docker-entrypoint.sh"},
			Cmd:        []string{"haproxy", "-f", "haproxy.cfg"},
			Env:        []string{"PATH=/usr/local/sbin:/usr/local/bin", "HAPROXY_VERSION=3.4.6"},
			WorkingDir: "/usr/local/etc/haproxy",
		}
		rt := newLaunchRuntime(t, map[string]string{"/etc/hostname": "x"}, nil, image)
		got := findServerLaunches(rt, serverLaunchSpec{Names: haproxyLaunch.Names, IsServer: haproxyLaunch.IsServer, Env: true})
		require.Len(t, got, 1)
		assert.Equal(t, serverLaunchImage, got[0].Source)
		assert.Equal(t, []string{"haproxy", "-f", "haproxy.cfg"}, got[0].Argv)
		assert.Equal(t, "3.4.6", got[0].Env["HAPROXY_VERSION"])
		assert.Equal(t, "/usr/local/etc/haproxy/haproxy.cfg", got[0].resolve("haproxy.cfg"))
	})

	t.Run("an image that starts another program", func(t *testing.T) {
		image := &tar.ImageConfig{Entrypoint: []string{"docker-entrypoint.sh"}, Cmd: []string{"postgres"}}
		rt := newLaunchRuntime(t, map[string]string{"/etc/hostname": "x"}, nil, image)
		assert.Empty(t, findServerLaunches(rt, haproxyLaunch))
	})
}

func TestFindServerLaunchesWindowsSkipsUnixProbes(t *testing.T) {
	rt := newLaunchRuntime(t, nil, nil, nil)
	base := rt.Connection.(*mock.Connection)
	base.Asset().Platform = &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}}
	conn := &serviceRecordingConnection{Connection: base}
	rt.Connection = conn

	assert.Empty(t, findServerLaunches(rt, ollamaLaunch))
	assert.Empty(t, conn.commands, "Windows must not run pgrep or Unix ps through PowerShell")
}

func TestServerLaunchResolve(t *testing.T) {
	assert.Equal(t, "/etc/haproxy/haproxy.cfg", serverLaunch{}.resolve("etc/haproxy/haproxy.cfg"), "systemd and a container without WORKDIR start in /")
	assert.Equal(t, "/var/lib/haproxy/a.cfg", serverLaunch{Dir: "/var/lib/haproxy"}.resolve("a.cfg"))
	assert.Equal(t, "/opt/alt.cfg", serverLaunch{Dir: "/var/lib/haproxy"}.resolve("/opt/alt.cfg"))
	assert.Equal(t, "", serverLaunch{Dir: "/x"}.resolve(""))
}

func TestHaproxyConfigFollowsRunningMaster(t *testing.T) {
	files := mergeFiles(haproxyImageProc, map[string]string{
		"/opt/alt.cfg":             haproxyAltCfg,
		"/etc/haproxy/haproxy.cfg": haproxyDecoyCfg,
	})
	rt := newLaunchRuntime(t, files, pgrepMissing("haproxy"), nil)
	res, err := NewResource(rt, "haproxy.config", nil)
	require.NoError(t, err)
	cfg := res.(*mqlHaproxyConfig)

	file := cfg.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, "/opt/alt.cfg", file.Data.Path.Data)

	global := cfg.GetGlobal()
	require.NoError(t, global.Error)
	assert.Equal(t, int64(999), global.Data.GetMaxconn().Data)
}

func TestHaproxyConfigFollowsImage(t *testing.T) {
	// haproxy:latest's configuration, with its config at the path the
	// image's Cmd names rather than the distribution default
	image := &tar.ImageConfig{
		Entrypoint: []string{"docker-entrypoint.sh"},
		Cmd:        []string{"haproxy", "-f", "/usr/local/etc/haproxy/haproxy.cfg"},
		WorkingDir: "/var/lib/haproxy",
	}
	rt := newLaunchRuntime(t, map[string]string{"/usr/local/etc/haproxy/haproxy.cfg": haproxyAltCfg}, nil, image)
	res, err := NewResource(rt, "haproxy.config", nil)
	require.NoError(t, err)
	cfg := res.(*mqlHaproxyConfig)

	file := cfg.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, "/usr/local/etc/haproxy/haproxy.cfg", file.Data.Path.Data)
	global := cfg.GetGlobal()
	require.NoError(t, global.Error)
	assert.Equal(t, int64(999), global.Data.GetMaxconn().Data)
}

// `ps -A -o pid= -o ppid= -o args=` on AIX 7.3 TL4 SP2 with the AIX Toolbox
// httpd started by `apachectl -k start`, cut to init, a few daemons and
// httpd's master (23658780) and workers.
const aixPsWithHttpd = `       0        0 swapper
       1        0 /etc/init
 5177764        1 /usr/sbin/srcmstr
 6095106        1 /usr/sbin/cron
11403638 23658780 /opt/freeware/sbin/httpd -k start
11600288 23658780 /opt/freeware/sbin/httpd -k start
11665786 23658780 /opt/freeware/sbin/httpd -k start
12714428  5177764 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
18153954 12714428 sshd-session: root [priv]
20119876 23658780 /opt/freeware/sbin/httpd -k start
21430742 23658780 /opt/freeware/sbin/httpd -k start
23658780        1 /opt/freeware/sbin/httpd -k start
`

// AIX has no pgrep, and its /proc has no command lines (psinfo, status):
// walking it read every pid and found nothing, at one round trip per pid.
func TestFindServerLaunchesAix(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "aix", Family: []string{"unix", "os"}}},
		mock.WithData(&mock.TomlData{
			Files: map[string]*mock.MockFileData{
				"/proc/1/psinfo": {Path: "/proc/1/psinfo", Content: "x"},
			},
			Commands: map[string]*mock.Command{
				"pgrep -x 'httpd'":     {Stderr: "ksh: pgrep:  not found", ExitStatus: 127},
				serverlaunch.PsCommand: {Stdout: aixPsWithHttpd},
			},
		}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	got := findServerLaunches(rt, serverLaunchSpec{Names: []string{"httpd"}})
	require.Len(t, got, 1)
	assert.Equal(t, serverLaunchProcess, got[0].Source)
	assert.Equal(t, 23658780, got[0].Pid)
	assert.Equal(t, []string{"/opt/freeware/sbin/httpd", "-k", "start"}, got[0].Argv)
}

// Measured: `pgrep -lx 'nginx|httpd|apache2|haproxy'` on debian:13 with
// haproxy 3.0.11 running, procps-ng 4.0.4, 2026-12-03. Synthetic: two names,
// a blank line and a line without a pid.
func TestParsePgrepNames(t *testing.T) {
	assert.Equal(t, map[string]bool{"haproxy": true}, parsePgrepNames("19 haproxy\n"))
	assert.Equal(t, map[string]bool{"nginx": true, "haproxy": true}, parsePgrepNames("7 nginx\n8 nginx\n\n19 haproxy\nnot a match\n"))
	assert.Empty(t, parsePgrepNames(""))
}

// Synthetic: pgrep exits 1 when nothing runs, which is an answer: an empty
// set, not nil. Asking about no name runs nothing.
func TestPgrepNames(t *testing.T) {
	runtime, _ := mockRuntime(t, debianPlatform, nil, map[string]string{"pgrep -lx 'haproxy'": "19 haproxy\n"})
	assert.Equal(t, map[string]bool{"haproxy": true}, pgrepNames(runtime, runtime.Connection.(shared.Connection), []string{"haproxy"}))
	assert.Equal(t, map[string]bool{}, pgrepNames(runtime, runtime.Connection.(shared.Connection), []string{"nginx"}))
	assert.Nil(t, pgrepNames(runtime, runtime.Connection.(shared.Connection), nil))
}

// macosPs is `ps -A -o pid= -o ppid= -o args=` on a macOS 27.2 VM running
// Homebrew's httpd 2.4.70, nginx 1.31.8 and postgresql@17 as `brew services`,
// trimmed to those and two system daemons. The nginx master rewrote its
// title, and the postgres backends theirs.
// Measured: macOS 27.2 (tart VM, Apple Silicon), 2026-12-05.
const macosPs = `    1     0 /sbin/launchd
   90     1 /usr/libexec/logd
 3170     1 nginx: master process /opt/homebrew/opt/nginx/bin/nginx -g daemon off;  
 3207  3170 nginx: worker process  
 3247     1 /opt/homebrew/opt/httpd/bin/httpd -D FOREGROUND
 3313  3247 /opt/homebrew/opt/httpd/bin/httpd -D FOREGROUND
 3314  3247 /opt/homebrew/opt/httpd/bin/httpd -D FOREGROUND
 3329     1 /opt/homebrew/opt/postgresql@17/bin/postgres -D /opt/homebrew/var/postgresql@17
 3365  3329 postgres: checkpointer   
 3366  3329 postgres: background writer   
`

// macOS has no /proc. pgrep answers there, but reading /proc for the pids it
// lists found nothing, so no server was ever found running; ps lists them.
// Fails if nothing replaces the /proc reads when /proc has no command lines.
func TestFindServerLaunchesMacos(t *testing.T) {
	rt, conn := mockRuntime(t, macosPlatform, map[string]string{"/etc/hosts": "x"}, map[string]string{
		// Measured: pgrep -x on the same VM.
		"pgrep -x 'httpd|apache2|httpd-prefork|httpd-worker|httpd-event'": "3247\n3313\n3314\n",
		"pgrep -x 'postgres'":  "3329\n",
		serverlaunch.PsCommand: macosPs,
	})

	got := findServerLaunches(rt, apacheLaunchSpec)
	require.Len(t, got, 1)
	assert.Equal(t, serverLaunchProcess, got[0].Source)
	assert.Equal(t, 3247, got[0].Pid)
	assert.Equal(t, []string{"/opt/homebrew/opt/httpd/bin/httpd", "-D", "FOREGROUND"}, got[0].Argv)

	// The environment cannot be read this way, which is said, not left empty.
	withEnv := findServerLaunches(rt, serverLaunchSpec{Names: []string{"postgres"}, Env: true})
	require.Len(t, withEnv, 1)
	assert.Equal(t, 3329, withEnv[0].Pid)
	assert.Nil(t, withEnv[0].Env)
	assert.ErrorIs(t, withEnv[0].EnvErr, errNoProcfs)

	// pgrep finding nothing is still an answer: ps is not run for it.
	conn.commands = nil
	assert.Empty(t, findServerLaunches(rt, serverLaunchSpec{Names: []string{"squid"}}))
	assert.Equal(t, []string{"pgrep -x 'squid'"}, conn.commands)
}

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
				"/proc/1/psinfo":           {Path: "/proc/1/psinfo", Content: "x"},
				"/opt/freeware/sbin/httpd": {Path: "/opt/freeware/sbin/httpd", StatData: mock.FileInfo{Mode: 0o755}},
			},
			Commands: map[string]*mock.Command{
				"pgrep -x 'httpd'":     {Stderr: "ksh: pgrep:  not found", ExitStatus: 127},
				serverlaunch.PsCommand: {Stdout: aixPsWithHttpd},
				// a root scan of the root-owned Toolbox httpd run by root
				"id -u":                  {Stdout: "0\n"},
				"ps -o uid= -p 23658780": {Stdout: "    0\n"},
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

// macosOwners are the owners and modes on a macOS 27.2 VM where the admin
// (uid 501) installed Homebrew, as `stat -L -f "%u %Lp"` printed them.
// Measured: macOS 27.2 (tart VM, Apple Silicon), 2026-12-05.
var macosOwners = map[string]mock.FileInfo{
	"/opt/homebrew":                                {Uid: 501, Mode: os.ModeDir | 0o755, IsDir: true},
	"/opt/homebrew/opt/httpd/bin/httpd":            {Uid: 501, Mode: 0o555},
	"/opt/homebrew/opt/nginx/bin/nginx":            {Uid: 501, Mode: 0o555},
	"/opt/homebrew/opt/postgresql@17/bin/postgres": {Uid: 501, Mode: 0o555},
	"/usr/sbin/httpd":                              {Uid: 0, Mode: 0o755},
}

// macosRuntime is a macOS runtime over files and command outputs, scanning
// as root (id -u answers 0) unless commands say otherwise. The servers in
// macosPs run as the admin, uid 501. Files listed in macosOwners or owners
// get that owner and mode; the rest belong to root.
func macosRuntime(t *testing.T, files map[string]string, owners map[string]mock.FileInfo, commands map[string]string) (*plugin.Runtime, *commandCountingConn) {
	t.Helper()
	data := &mock.TomlData{Files: map[string]*mock.MockFileData{}, Commands: map[string]*mock.Command{}}
	set := func(p string, fi mock.FileInfo, content string) {
		data.Files[p] = &mock.MockFileData{Path: p, Content: content, StatData: fi}
	}
	for p, content := range files {
		set(p, mock.FileInfo{Mode: 0o644, Size: int64(len(content))}, content)
		for dir := path.Dir(p); dir != "/" && data.Files[dir] == nil; dir = path.Dir(dir) {
			set(dir, mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}, "")
		}
	}
	for _, m := range []map[string]mock.FileInfo{macosOwners, owners} {
		for p, fi := range m {
			content := ""
			if f, ok := data.Files[p]; ok {
				content = f.Content
			}
			set(p, fi, content)
		}
	}
	all := map[string]string{
		"id -u":              "0\n",
		"ps -o uid= -p 3170": "  501\n",
		"ps -o uid= -p 3247": "  501\n",
		"ps -o uid= -p 3329": "  501\n",
	}
	maps0.Copy(all, commands)
	for cmd, stdout := range all {
		data.Commands[cmd] = &mock.Command{Command: cmd, Stdout: stdout}
	}
	m, err := mock.New(0, &inventory.Asset{Platform: macosPlatform}, mock.WithData(data))
	require.NoError(t, err)
	conn := &commandCountingConn{Connection: m}
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}, conn
}

// macOS has no /proc. pgrep answers there, but reading /proc for the pids it
// lists found nothing, so no server was ever found running; ps lists them.
// Fails if nothing replaces the /proc reads when /proc has no command lines.
func TestFindServerLaunchesMacos(t *testing.T) {
	rt, conn := macosRuntime(t, nil, nil, map[string]string{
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

// Synthetic: decoys another local user (uid 502) could start. Fails if a ps
// row stands in for a pid pgrep did not report, or if a process found through
// ps is acted on without being trusted.
func TestFindServerLaunchesMacosDecoys(t *testing.T) {
	const decoyPs = macosPs + " 4000     1 /tmp/x/httpd -f /tmp/x/httpd.conf\n 4001     1 /usr/sbin/httpd -f /Users/eve/httpd.conf\n 4002     1 /opt/homebrew/opt/httpd/bin/httpd -f /Users/eve/httpd.conf\n"
	decoyUIDs := map[string]string{
		"ps -o uid= -p 4000": "  502\n",
		"ps -o uid= -p 4001": "  502\n",
		"ps -o uid= -p 4002": "  502\n",
	}
	owners := map[string]mock.FileInfo{"/tmp/x/httpd": {Uid: 502, Mode: 0o755}}

	t.Run("a pid pgrep did not report is not a candidate", func(t *testing.T) {
		cmds := map[string]string{"pgrep -x 'httpd|apache2|httpd-prefork|httpd-worker|httpd-event'": "3247\n", serverlaunch.PsCommand: " 4000     1 /tmp/x/httpd -f /tmp/x/httpd.conf\n 3247     1 /opt/homebrew/opt/httpd/bin/httpd -D FOREGROUND\n"}
		maps0.Copy(cmds, decoyUIDs)
		rt, _ := macosRuntime(t, nil, owners, cmds)
		got := findServerLaunches(rt, apacheLaunchSpec)
		require.Len(t, got, 1)
		assert.Equal(t, 3247, got[0].Pid)
	})

	for _, decoy := range []string{"4000", "4001", "4002"} {
		t.Run("untrusted decoy "+decoy, func(t *testing.T) {
			cmds := map[string]string{"pgrep -x 'httpd|apache2|httpd-prefork|httpd-worker|httpd-event'": decoy + "\n", serverlaunch.PsCommand: decoyPs}
			maps0.Copy(cmds, decoyUIDs)
			rt, _ := macosRuntime(t, nil, owners, cmds)
			assert.Empty(t, findServerLaunches(rt, apacheLaunchSpec))
		})
	}
}

func TestTrustedServerProcess(t *testing.T) {
	owners := map[string]mock.FileInfo{
		"/tmp/x/nginx":            {Uid: 502, Mode: 0o755},
		"/usr/sbin/writable":      {Uid: 0, Mode: 0o775},
		"/usr/local/bin/nginx":    {Uid: 501, Mode: 0o755},
		"/opt/homebrew/bin/other": {Uid: 502, Mode: 0o755},
	}
	trusted := func(scan string, procUID int64, bin string) bool {
		rt, conn := macosRuntime(t, nil, owners, map[string]string{"id -u": scan})
		return trustedServerProcess(rt, conn, procUID, bin)
	}
	// Measured owners (macosOwners), root scan.
	assert.True(t, trusted("0\n", 501, "/opt/homebrew/opt/nginx/bin/nginx"), "Homebrew service run by the prefix owner")
	assert.True(t, trusted("0\n", 0, "/usr/sbin/httpd"))
	// Synthetic decoys and edge cases.
	assert.False(t, trusted("0\n", 502, "/opt/homebrew/opt/nginx/bin/nginx"), "another user running the Homebrew binary")
	assert.False(t, trusted("0\n", 502, "/usr/sbin/httpd"), "another user running a root binary with its own options")
	assert.False(t, trusted("0\n", 502, "/tmp/x/nginx"), "a user's binary outside a package prefix")
	assert.False(t, trusted("0\n", 502, "/opt/homebrew/bin/other"), "a binary in a prefix its runner does not own")
	assert.False(t, trusted("0\n", 501, "/usr/local/bin/nginx"), "/usr/local is root's here")
	assert.False(t, trusted("0\n", 0, "/usr/sbin/writable"), "group-writable binary")
	assert.False(t, trusted("0\n", 0, "/usr/sbin/missing"))
	assert.False(t, trusted("0\n", 0, "/opt/homebrew/../../tmp/x/nginx"), "unclean path")
	assert.True(t, trusted("0\n", 0, "nginx"), "relative argv[0]: root process")
	assert.False(t, trusted("0\n", 502, "nginx"), "relative argv[0]: another user's process")
	assert.True(t, trusted("502\n", 502, "/tmp/x/nginx"), "a non-root scan trusts its own user")
	assert.False(t, trusted("", 0, "/usr/sbin/httpd"), "unknown scan user")
}

func TestRunnableServerBinary(t *testing.T) {
	owners := map[string]mock.FileInfo{
		"/tmp/x/nginx":       {Uid: 502, Mode: 0o755},
		"/usr/sbin/writable": {Uid: 0, Mode: 0o757},
	}
	runnable := func(scan, bin string) bool {
		rt, conn := macosRuntime(t, nil, owners, map[string]string{"id -u": scan})
		return runnableServerBinary(rt, conn, bin)
	}
	// Measured owners (macosOwners).
	assert.True(t, runnable("0\n", "/usr/sbin/httpd"))
	assert.False(t, runnable("0\n", "/opt/homebrew/opt/nginx/bin/nginx"), "root does not run what the admin can replace")
	assert.True(t, runnable("501\n", "/opt/homebrew/opt/nginx/bin/nginx"), "the admin's own scan may")
	// Synthetic.
	assert.False(t, runnable("0\n", "/tmp/x/nginx"))
	assert.False(t, runnable("0\n", "/usr/sbin/writable"))
	assert.False(t, runnable("0\n", "nginx"))
	assert.False(t, runnable("", "/usr/sbin/httpd"))
}

// aixPsWithDatabases is `ps -A -o pid= -o ppid= -o args=` on AIX 7.3 TL4 SP2
// with the AIX Toolbox's MariaDB 10.4.26 (startsrc -s mariadb), PostgreSQL
// 11.21 (pg_ctl start) and nginx 1.29.7 running, cut to init, srcmstr and
// those servers. AIX's ps shows the titles the postgres backends set without
// their colon.
// Measured: AIX 7.3 TL4 SP2 (7300-04-02-2633), 2026-12-05.
const aixPsWithDatabases = `       1        0 /etc/init
 4653540        1 /usr/sbin/srcmstr
 5243164 18940192 postgres background writer   
11600324 18940192 postgres stats collector   
12452150 18940192 postgres logical replication launcher   
15139312 18940192 postgres walwriter   
15335784        1 /opt/freeware/sbin/nginx
18743664  4653540 /opt/freeware/libexec/mysqld
18940192        1 /opt/freeware/bin/postgres -D /opt/freeware/var/lib/pgsql/data
19988842 18940192 postgres autovacuum launcher   
20644126 15335784 /opt/freeware/sbin/nginx
21365200 18940192 postgres checkpointer   
`

// aixDatabaseOwners are the server binaries on that host, with the owner
// and mode stat printed. mysqld runs as mysql (27), postgres as postgres
// (64200).
// Measured: AIX 7.3 TL4 SP2 (7300-04-02-2633), 2026-12-05.
var aixDatabaseOwners = map[string]mock.FileInfo{
	"/opt/freeware/bin/postgres":   {Uid: 0, Mode: 0o755, Size: 9293542},
	"/opt/freeware/libexec/mysqld": {Uid: 0, Mode: 0o755, Size: 41343316},
	"/opt/freeware/sbin/nginx":     {Uid: 0, Mode: 0o755, Size: 1567005},
}

// aixRuntime is an AIX runtime over files and command outputs, as a root
// scan (id -u answers 0) unless commands say otherwise. AIX has no pgrep, and
// its /proc has no command lines. The servers in aixPsWithDatabases run as
// ps -o uid= reported. Files listed in aixDatabaseOwners or owners get that
// owner and mode; the rest belong to root.
func aixRuntime(t *testing.T, files map[string]string, owners map[string]mock.FileInfo, commands map[string]string) *plugin.Runtime {
	t.Helper()
	data := &mock.TomlData{Files: map[string]*mock.MockFileData{}, Commands: map[string]*mock.Command{}}
	set := func(p string, fi mock.FileInfo, content string) {
		data.Files[p] = &mock.MockFileData{Path: p, Content: content, StatData: fi}
	}
	for p, content := range files {
		set(p, mock.FileInfo{Mode: 0o644, Size: int64(len(content))}, content)
		for dir := path.Dir(p); dir != "/" && data.Files[dir] == nil; dir = path.Dir(dir) {
			set(dir, mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}, "")
		}
	}
	for _, m := range []map[string]mock.FileInfo{aixDatabaseOwners, owners} {
		for p, fi := range m {
			content := ""
			if f, ok := data.Files[p]; ok {
				content = f.Content
			}
			set(p, fi, content)
		}
	}
	all := map[string]string{
		"id -u":                  "0\n",
		"ps -o uid= -p 15335784": "    0\n",
		"ps -o uid= -p 18743664": "   27\n",
		"ps -o uid= -p 18940192": "64200\n",
		serverlaunch.PsCommand:   aixPsWithDatabases,
	}
	for _, bin := range []string{"/opt/freeware/libexec/mysqld", "/opt/freeware/sbin/nginx"} {
		ls, lsOut := rootOwnedLs(bin)
		all[ls] = lsOut
	}
	maps0.Copy(all, commands)
	for cmd, stdout := range all {
		data.Commands[cmd] = &mock.Command{Command: cmd, Stdout: stdout}
	}
	for _, names := range []string{"mysqld|mariadbd", "mongod", "postgres|postmaster"} {
		cmd := "pgrep -x '" + names + "'"
		data.Commands[cmd] = &mock.Command{Command: cmd, Stderr: "ksh: pgrep:  not found", ExitStatus: 127}
	}
	m, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "aix", Family: []string{"unix", "os"}}}, mock.WithData(data))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: m, Resources: &syncx.Map[plugin.Resource]{}}
}

// AIX runs its database servers as their own accounts from root's binaries.
// Nothing in ps tells such a process from another user's running the same
// binary with options of its own, so a root scan trusts neither: the
// configuration is then found where the package puts it.
func TestTrustedServerProcessAix(t *testing.T) {
	trusted := func(scan string, procUID int64, bin string) bool {
		rt := aixRuntime(t, nil, nil, map[string]string{"id -u": scan})
		return trustedServerProcess(rt, rt.Connection.(shared.Connection), procUID, bin)
	}
	// Measured: the servers of aixPsWithDatabases.
	assert.True(t, trusted("0\n", 0, "/opt/freeware/sbin/nginx"), "root's nginx run by root")
	assert.False(t, trusted("0\n", 64200, "/opt/freeware/bin/postgres"), "root's postgres run by postgres")
	assert.False(t, trusted("0\n", 27, "/opt/freeware/libexec/mysqld"), "root's mysqld run by mysql")
	assert.True(t, trusted("64200\n", 64200, "/opt/freeware/bin/postgres"), "a scan as postgres trusts its own server")
	// Synthetic: another user (mqlscan, 206) runs root's postgres.
	assert.False(t, trusted("0\n", 206, "/opt/freeware/bin/postgres"), "another user running root's postgres with its own -D")
}

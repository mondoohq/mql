// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

const (
	linuxPsCommand   = "ps axo pid,pcpu,pmem,vsz,rss,tty,stat,stime,time,uid,command"
	findSocketsCmd   = "find /proc/[0-9]*/fd -maxdepth 1 -lname 'socket:*' -printf '%f %l %h\\n' 2>/dev/null"
	alpinePlatformID = "alpine"
)

func alpineUnixProcessManager(t *testing.T, commands map[string]*mock.Command) (*UnixProcessManager, *countingConn) {
	t.Helper()
	pf := &inventory.Platform{Name: alpinePlatformID, Family: []string{"linux", "unix", "os"}}
	base, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{Commands: commands}))
	require.NoError(t, err)
	conn := &countingConn{Connection: base}
	return &UnixProcessManager{conn: conn, platform: pf}, conn
}

// Measured: Alpine 3.21.10 on EC2 over SSH with doas, BusyBox v1.37.0 ps and
// find (no procps-ng, no findutils), 2026-12-05. The ps output is what that
// host printed for the procps command line; the /proc and fd dumps are
// procDumpCommand and socketInodesDumpCommand run on it, cut to pids 1, 2,
// 2237 (sshd) and 2933 (inetd). Expected values match a local scan there.
func TestUnixProcessManagerBusyBoxReadsProc(t *testing.T) {
	upm, _ := alpineUnixProcessManager(t, map[string]*mock.Command{
		linuxPsCommand:          {Stdout: readFixture(t, "ps-busybox-alpine321.txt")},
		procDumpCommand():       {Stdout: readFixture(t, "procdump-alpine321-ssh.bin")},
		findSocketsCmd:          {ExitStatus: 1},
		socketInodesDumpCommand: {Stdout: readFixture(t, "sockdump-alpine321-ssh.txt")},
	})

	list, err := upm.List()
	require.NoError(t, err)
	assert.Equal(t, map[int64]string{
		1:    "init|/sbin/init|S (sleeping)",
		2:    "kthreadd|kthreadd|S (sleeping)",
		2237: "sshd|sshd: /usr/sbin/sshd [listener] 0 of 200-300 startups|S (sleeping)",
		2933: "inetd|/usr/sbin/inetd -f|S (sleeping)",
	}, procs(list))

	p, err := upm.Process(1)
	require.NoError(t, err)
	assert.Equal(t, "/sbin/init", p.Command)

	sockets, err := upm.ListSocketInodesByProcess()
	require.NoError(t, err)
	assert.Equal(t, []int64{14012, 14014}, sockets[2237].Data)
	assert.Equal(t, []int64{16430, 16431, 16432, 16433}, sockets[2933].Data)
	assert.Empty(t, sockets[1].Data)
}

// Synthetic: neither ps nor the /proc dump works (no base64); the error names
// both, so the ps failure is not hidden.
func TestUnixProcessManagerPsAndProcFail(t *testing.T) {
	upm, _ := alpineUnixProcessManager(t, map[string]*mock.Command{
		linuxPsCommand:    {Stdout: readFixture(t, "ps-busybox-alpine321.txt")},
		procDumpCommand(): {ExitStatus: 4},
	})

	_, err := upm.List()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error parsing ps output: PID   USER     TIME  COMMAND")
	assert.Contains(t, err.Error(), "reading /proc exited with 4")
}

// Synthetic: GNU find run without root exits 1 for the fd directories it
// cannot read, but lists the sockets it could. Those are used, and the ls
// dump does not run.
func TestUnixProcessManagerGnuFindPartialStaysOnFind(t *testing.T) {
	upm, conn := alpineUnixProcessManager(t, map[string]*mock.Command{
		findSocketsCmd: {Stdout: "3 socket:[41866685] /proc/1234/fd\n", ExitStatus: 1},
	})

	sockets, err := upm.ListSocketInodesByProcess()
	require.NoError(t, err)
	require.Len(t, sockets, 1)
	assert.Equal(t, []int64{41866685}, sockets[1234].Data)
	assert.Zero(t, conn.calls[socketInodesDumpCommand])
}

// Measured: macOS 27.2 VM (Apple silicon), ps run as root, 2026-12-05
// (testdata/macos27.toml). macOS ps prints the command line unquoted, so a
// binary under a path with spaces was cut at the first space ("Software",
// "Siri", "Image", "Keychain"), and the STAT column was never mapped.
func TestUnixProcessManagerMacOSExecutableAndState(t *testing.T) {
	pf := &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithPath("./testdata/macos27.toml"))
	require.NoError(t, err)
	upm := &UnixProcessManager{conn: conn, platform: pf}

	list, err := upm.List()
	require.NoError(t, err)
	require.Len(t, list, 11)

	byPid := map[int64]*OSProcess{}
	for _, p := range list {
		byPid[p.Pid] = p
	}
	want := map[int64]struct{ exe, state string }{
		1:    {"launchd", "S (sleeping)"},
		255:  {"suhelperd", "S (sleeping)"},
		275:  {"softwareupdated", "S (sleeping)"},
		407:  {"Siri AI", "S (sleeping)"},
		430:  {"icdd", "S (sleeping)"},
		3666: {"Keychain Circle Notification", "S (sleeping)"},
		// retitled processes have no path in comm and keep the first word of
		// the command, as before
		3170:  {"nginx:", "S (sleeping)"},
		77037: {"sshd-session:", "S (sleeping)"},
		77038: {"<defunct>", "Z (zombie)"},
	}
	for pid, w := range want {
		p, ok := byPid[pid]
		require.True(t, ok, "pid %d", pid)
		assert.Equal(t, w.exe, p.Executable, "pid %d executable", pid)
		assert.Equal(t, w.state, p.State, "pid %d state", pid)
	}
}

func TestDarwinExecutable(t *testing.T) {
	tests := []struct {
		name, comm, command string
		want                string
		ok                  bool
	}{
		{
			// Measured: macOS 27.2, ps comm and command of softwareupdated.
			name:    "path with spaces",
			comm:    "/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated",
			command: "/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated",
			want:    "softwareupdated", ok: true,
		},
		{
			// Measured: macOS 27.2, nginx rewrote its title; the path inside it is an argument.
			name:    "retitled process",
			comm:    "nginx: master process /opt/homebrew/opt/nginx/bin/nginx -g daemon off;",
			command: "nginx: master process /opt/homebrew/opt/nginx/bin/nginx -g daemon off;",
		},
		{
			// Synthetic: comm and command disagree (the process exited and the
			// pid was reused between the two ps calls); no target showed this.
			name:    "comm does not start the command",
			comm:    "/usr/libexec/other",
			command: "/usr/sbin/sshd -D",
		},
		{
			// Synthetic: a comm ending in a slash names no file.
			name:    "trailing slash",
			comm:    "/usr/bin/",
			command: "/usr/bin/ -x",
		},
		{name: "no comm", comm: "", command: "/sbin/launchd"},
	}
	for _, tt := range tests {
		got, ok := darwinExecutable(tt.comm, tt.command)
		assert.Equal(t, tt.ok, ok, tt.name)
		assert.Equal(t, tt.want, got, tt.name)
	}
}

func TestDarwinProcessState(t *testing.T) {
	tests := []struct{ stat, want string }{
		// Measured: macOS 27.2 ps STAT values.
		{"Ss", "S (sleeping)"},
		{"R", "R (running)"},
		{"Z", "Z (zombie)"},
		{"U", "U (disk sleep)"},
		// Synthetic: the other letters of macOS ps(1); no target showed these.
		{"I", "I (idle)"},
		{"T+", "T (stopped)"},
		// Synthetic: an undocumented letter is kept, nothing stays nothing.
		{"Q", "Q"},
		{"", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, darwinProcessState(tt.stat), "stat %q", tt.stat)
	}
}

// Synthetic: the four columns of BusyBox ps with a password; no target was
// scanned with one.
func TestErrorParsingPsHasNoCommand(t *testing.T) {
	err := &ErrorParsingPs{Line: "    7 root      0:00 mysql -pFixture1"}
	assert.Equal(t, "error parsing ps output: 7 root 0:00 ...", err.Error())
}

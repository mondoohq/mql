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

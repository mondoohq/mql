// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func listSessions(t *testing.T, rt *plugin.Runtime) []*mqlSession {
	t.Helper()
	raw, err := CreateResource(rt, "sessions", nil)
	require.NoError(t, err)
	list := raw.(*mqlSessions).GetList()
	require.NoError(t, list.Error)
	res := make([]*mqlSession, len(list.Data))
	for i, s := range list.Data {
		res[i] = s.(*mqlSession)
	}
	return res
}

func TestSessions(t *testing.T) {
	linux := []string{"ubuntu", "linux", "unix"}

	t.Run("ubuntu 24.04: logind and utmp merged", func(t *testing.T) {
		// Measured: Ubuntu 24.04.5 (arm64), 2026-12-10. Session 8 is an SSH
		// login without a terminal, session 9 one with pts/0; `who -u` lists
		// only the second. Expected values match `loginctl list-sessions`.
		rt, _ := loggedInTestRuntime(t, linux, &mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: "alice    pts/0        Dec 10 17:40   .          3030 (192.168.5.2)\n"}},
			Files: map[string]*mock.MockFileData{
				"/run/systemd/sessions":       logindSessionsDirEntry,
				"/run/systemd/sessions/8":     {Path: "/run/systemd/sessions/8", Content: readLoginsessionTestdata(t, "ubuntu2404-ssh-nopty-8")},
				"/run/systemd/sessions/8.ref": {Path: "/run/systemd/sessions/8.ref", Content: ""},
				"/run/systemd/sessions/9":     {Path: "/run/systemd/sessions/9", Content: readLoginsessionTestdata(t, "ubuntu2404-ssh-pty-9")},
			},
		})
		got := listSessions(t, rt)
		require.Len(t, got, 2)

		assert.Equal(t, "8", got[0].Id.Data)
		assert.Equal(t, "alice", got[0].UserName.Data)
		assert.True(t, got[0].Tty.IsNull())
		assert.Equal(t, "192.168.5.2", got[0].RemoteHost.Data)
		assert.Equal(t, int64(1826), got[0].Pid.Data)
		assert.Equal(t, []any{"logind"}, got[0].Sources.Data)

		assert.Equal(t, "9", got[1].Id.Data)
		assert.Equal(t, "pts/0", got[1].Tty.Data)
		assert.Equal(t, int64(3030), got[1].Pid.Data)
		assert.Equal(t, time.UnixMicro(1796924418869553).UTC(), *got[1].LoginTime.Data)
		assert.Equal(t, "tty", got[1].Type.Data)
		assert.Equal(t, "user", got[1].Class.Data)
		assert.Equal(t, "active", got[1].State.Data)
		assert.Equal(t, []any{"logind", "utmp"}, got[1].Sources.Data)
	})

	t.Run("utmp entry joined through its cgroup", func(t *testing.T) {
		// Synthetic: the utmp process is not the leader but runs in the
		// session's scope; no target showed this.
		rt, _ := loggedInTestRuntime(t, linux, &mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: "alice    pts/0        Dec 10 17:40   .          3078 (192.168.5.2)\n"}},
			Files: map[string]*mock.MockFileData{
				"/run/systemd/sessions":   logindSessionsDirEntry,
				"/run/systemd/sessions/9": {Path: "/run/systemd/sessions/9", Content: readLoginsessionTestdata(t, "ubuntu2404-ssh-pty-9")},
				"/proc/3078/cgroup":       {Path: "/proc/3078/cgroup", Content: "0::/user.slice/user-501.slice/session-9.scope\n"},
			},
		})
		got := listSessions(t, rt)
		require.Len(t, got, 1)
		assert.Equal(t, "pts/0", got[0].Tty.Data)
		assert.Equal(t, int64(3030), got[0].Pid.Data, "the leader, not the utmp process")
	})

	t.Run("busybox: who -u unsupported", func(t *testing.T) {
		// Synthetic: BusyBox `who` rejects -u with its usage text and exit 1;
		// no target showed this.
		rt, _ := loggedInTestRuntime(t, []string{"alpine", "linux", "unix"}, &mock.TomlData{
			Commands: map[string]*mock.Command{
				whoCommand:       {Stderr: "who: unrecognized option: u\nBusyBox v1.37.0 multi-call binary.", ExitStatus: 1},
				whoCommandNoPids: {Stdout: "root            tty1            old     Dec  4 21:07:33  \n"},
			},
		})
		got := listSessions(t, rt)
		require.Len(t, got, 1)
		assert.Equal(t, "root", got[0].UserName.Data)
		assert.Equal(t, "tty1", got[0].Tty.Data)
		assert.True(t, got[0].Id.IsNull())
		assert.True(t, got[0].Pid.IsNull())
		assert.True(t, got[0].RemoteHost.IsNull())
		assert.True(t, got[0].Type.IsNull())
		assert.Equal(t, []any{"utmp"}, got[0].Sources.Data)
	})

	t.Run("macos: two logins of one user stay apart", func(t *testing.T) {
		// Measured: macOS 27.2 (Darwin 27.2.0, arm64), 2026-12-10.
		rt, _ := loggedInTestRuntime(t, []string{"darwin", "bsd", "unix"}, &mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: "alice            console      Dec 10 17:13 00:22      431 \n" +
				"alice            ttys000      Dec 10 17:27   .       6594 \n"}},
		})
		got := listSessions(t, rt)
		require.Len(t, got, 2)
		assert.NotEqual(t, got[0].MqlID(), got[1].MqlID())
		assert.Equal(t, "console", got[0].Tty.Data)
		assert.Equal(t, int64(6594), got[1].Pid.Data)
	})

	t.Run("windows", func(t *testing.T) {
		// Synthetic: `query user` layout from the Windows Server reference;
		// no Windows target was scanned.
		rt, _ := loggedInTestRuntime(t, []string{"windows"}, &mock.TomlData{
			Commands: map[string]*mock.Command{"query user": {Stdout: " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n" +
				">administrator         console             1  Active      none   12/10/2026 9:13 AM\n"}},
		})
		got := listSessions(t, rt)
		require.Len(t, got, 1)
		assert.Equal(t, "1", got[0].Id.Data)
		assert.Equal(t, "console", got[0].Tty.Data)
		assert.Equal(t, "Active", got[0].State.Data)
		assert.True(t, got[0].LoginTime.IsNull())
	})

	t.Run("user resolves or is null", func(t *testing.T) {
		// Synthetic: one session of a local account and one of a name with
		// no account; no target showed this.
		rt, _ := loggedInTestRuntime(t, []string{"darwin", "bsd", "unix"}, &mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: "alice    ttys000      Dec 10 17:27   .       6594\nghost    ttys001      Dec 10 17:28   .       6600\n"}},
		})
		alice := newTestUser(rt, "alice", "")
		seedUsersCache(t, rt, alice)
		got := listSessions(t, rt)
		require.Len(t, got, 2)
		u, err := got[0].user()
		require.NoError(t, err)
		assert.Same(t, alice, u)
		u, err = got[1].user()
		require.NoError(t, err)
		assert.Nil(t, u)
		assert.True(t, got[1].User.IsNull())
	})
}

// Synthetic: every message below; no Windows target was scanned for them.
func TestQueryUserError(t *testing.T) {
	t.Run("nobody logged on", func(t *testing.T) {
		assert.NoError(t, queryUserError(1, "", "No User exists for *\r\n"))
	})

	t.Run("nobody logged on, other display language", func(t *testing.T) {
		assert.NoError(t, queryUserError(1, "", "Kein Benutzer für * vorhanden\r\n"))
		// Synthetic: a language that puts no spaces around the value.
		assert.NoError(t, queryUserError(1, "", "*のユーザーは存在しません\r\n"))
	})

	t.Run("query.exe missing", func(t *testing.T) {
		err := queryUserError(9009, "",
			"'query' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		assert.ErrorContains(t, err, "not recognized")
	})

	t.Run("error that mentions a wildcard", func(t *testing.T) {
		assert.Error(t, queryUserError(1, "", "Error 0x000006BA enumerating sessions for C:/Users/*\r\n"))
		assert.Error(t, queryUserError(1, "", "Error [5]: Access is denied.\r\nQuery for * failed\r\n"))
	})

	t.Run("query fails", func(t *testing.T) {
		assert.Error(t, queryUserError(1, "", "Invalid parameter(s)\r\nQUERY { PROCESS | SESSION | TERMSERVER | USER }\r\n"))
	})

	t.Run("sessions fails instead of listing nobody", func(t *testing.T) {
		rt, _ := loggedInTestRuntime(t, []string{"windows"}, &mock.TomlData{
			Commands: map[string]*mock.Command{"query user": {Stderr: "'query' is not recognized", ExitStatus: 9009}},
		})
		_, err := loggedInUsers(rt)
		assert.ErrorContains(t, err, "not recognized")
	})
}

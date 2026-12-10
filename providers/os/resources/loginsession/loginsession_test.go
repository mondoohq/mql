// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package loginsession

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readTestdata(t *testing.T, name string) string {
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return string(data)
}

func usec(v int64) time.Time { return time.UnixMicro(v).UTC() }

func TestParseLogindSession(t *testing.T) {
	cases := []struct {
		name    string
		id      string
		content string
		want    Session
		wantOk  bool
	}{
		// Measured: Ubuntu 26.04 (arm64), 2026-12-04, alice logged in over
		// SSH. logind writes one session for the login and one for alice's
		// systemd --user manager.
		{
			name: "ubuntu 26.04 ssh login", id: "c5", content: readTestdata(t, "ubuntu2604-ssh-c5"), wantOk: true,
			want: Session{ID: "c5", User: "alice", RemoteHost: "::1", LoginTime: usec(1796418458152505), PID: 511945, Type: "tty", Class: "user", State: "active", Sources: []string{SourceLogind}},
		},
		{name: "ubuntu 26.04 user manager", id: "c6", content: readTestdata(t, "ubuntu2604-manager-c6"), wantOk: false},
		// Measured: Ubuntu 26.04.1 (arm64, systemd 259), 2026-12-10, SSH
		// login without a terminal and its CLASS=manager-early user manager.
		{
			name: "ubuntu 26.04.1 ssh login", id: "7", content: readTestdata(t, "ubuntu2604-ssh-7"), wantOk: true,
			want: Session{ID: "7", User: "alice", LoginTime: usec(1796924256476827), PID: 2111, Type: "tty", Class: "user", State: "active", Sources: []string{SourceLogind}},
		},
		{name: "ubuntu 26.04.1 manager-early", id: "6", content: readTestdata(t, "ubuntu2604-manager-early-6"), wantOk: false},
		// Measured: Ubuntu 24.04.5 (arm64, systemd 255), 2026-12-10, SSH
		// login with a terminal. logind records no TTY for it.
		{
			name: "ubuntu 24.04 ssh login", id: "9", content: readTestdata(t, "ubuntu2404-ssh-pty-9"), wantOk: true,
			want: Session{ID: "9", User: "alice", RemoteHost: "192.168.5.2", LoginTime: usec(1796924418869553), PID: 3030, Type: "tty", Class: "user", State: "active", Sources: []string{SourceLogind}},
		},
		// Measured: Debian 13.8 (arm64), 2026-12-04, SSH login (trimmed).
		{
			name: "debian 13 ssh login while opening", id: "3", wantOk: true,
			content: "# This is private data. Do not parse.\nUID=2501\nUSER=alice\nACTIVE=1\nSTATE=opening\nREMOTE=1\nTYPE=tty\nCLASS=user\nSERVICE=sshd\n",
			want:    Session{ID: "3", User: "alice", Type: "tty", Class: "user", State: "opening", Sources: []string{SourceLogind}},
		},
		// Synthetic: a local text console login and a quoted value as
		// env_file_fputs_escaped writes it; no target showed this.
		{
			name: "console login", id: "1", wantOk: true,
			content: "USER=bob\nSTATE=online\nCLASS=user\nTYPE=tty\nTTY=tty1\nREMOTE_HOST=\"host with \\\"quote\\\" and \\$\"\nLEADER=812\n",
			want:    Session{ID: "1", User: "bob", TTY: "tty1", RemoteHost: `host with "quote" and $`, PID: 812, Type: "tty", Class: "user", State: "online", Sources: []string{SourceLogind}},
		},
		// Synthetic: a session left behind after logout; no target showed this.
		{name: "closing session", content: "USER=bob\nSTATE=closing\nCLASS=user\n", wantOk: false},
		// Synthetic: early root login and a file without CLASS; no target showed this.
		{name: "user-early", content: "USER=root\nSTATE=active\nCLASS=user-early\n", wantOk: true, want: Session{User: "root", State: "active", Class: "user-early", Sources: []string{SourceLogind}}},
		{name: "no class", content: "USER=carol\nSTATE=active\n", wantOk: true, want: Session{User: "carol", State: "active", Sources: []string{SourceLogind}}},
		// Synthetic: greeter and background sessions; no target showed this.
		{name: "greeter", content: "USER=gdm\nSTATE=active\nCLASS=greeter\n", wantOk: false},
		{name: "background", content: "USER=dave\nSTATE=active\nCLASS=background\n", wantOk: false},
		{name: "no user", content: "STATE=active\nCLASS=user\n", wantOk: false},
		// Synthetic: a malformed timestamp and leader; no target showed this.
		{name: "malformed numbers", content: "USER=erin\nSTATE=active\nREALTIME=soon\nLEADER=-\n", wantOk: true, want: Session{User: "erin", State: "active", Sources: []string{SourceLogind}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, ok := ParseLogindSession(tc.id, tc.content)
			assert.Equal(t, tc.wantOk, ok)
			if tc.wantOk {
				assert.Equal(t, tc.want, s)
			}
		})
	}
}

func TestCgroupSessionID(t *testing.T) {
	// Measured: Ubuntu 24.04.5, 2026-12-10, /proc/<pid>/cgroup of an SSH
	// session leader and of the user manager.
	assert.Equal(t, "9", CgroupSessionID("0::/user.slice/user-501.slice/session-9.scope\n"))
	assert.Equal(t, "", CgroupSessionID("0::/user.slice/user-501.slice/user@501.service/init.scope\n"))
	// Synthetic: cgroup v1 hierarchy with a name=systemd line; no target showed this.
	assert.Equal(t, "c2", CgroupSessionID("12:pids:/user.slice/user-1000.slice\n1:name=systemd:/user.slice/user-1000.slice/session-c2.scope\n"))
	// Synthetic: absent and malformed content; no target showed this.
	assert.Equal(t, "", CgroupSessionID(""))
	assert.Equal(t, "", CgroupSessionID("0::/system.slice/session-.scope\n"))
}

func TestParseWho(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 45, 0, 0, time.UTC)
	at := func(mo time.Month, d, h, m int) time.Time { return time.Date(2026, mo, d, h, m, 0, 0, time.UTC) }

	t.Run("macos who -u", func(t *testing.T) {
		// Measured: macOS 27.2 (Darwin 27.2.0, arm64), 2026-12-10,
		// `env LC_ALL=C TZ=UTC0 who -u` with a GUI login and two terminals.
		out := "alice            console      Dec 10 17:13 00:22      431 \n" +
			"alice            ttys000      Dec 10 17:27   .       6594 \n" +
			"alice            ttys008      Dec 10 17:22   .       4000 \n"
		assert.Equal(t, []Session{
			{User: "alice", TTY: "console", LoginTime: at(12, 10, 17, 13), PID: 431, Sources: []string{SourceUtmp}},
			{User: "alice", TTY: "ttys000", LoginTime: at(12, 10, 17, 27), PID: 6594, Sources: []string{SourceUtmp}},
			{User: "alice", TTY: "ttys008", LoginTime: at(12, 10, 17, 22), PID: 4000, Sources: []string{SourceUtmp}},
		}, ParseWho(out, now))
	})

	t.Run("gnu who -u", func(t *testing.T) {
		// Measured: Ubuntu 24.04.5, GNU coreutils 9.4, 2026-12-10,
		// `env LC_ALL=C TZ=UTC0 who -u` with an SSH login.
		out := "alice    pts/0        Dec 10 17:40   .          3030 (192.168.5.2)\n"
		assert.Equal(t, []Session{
			{User: "alice", TTY: "pts/0", LoginTime: at(12, 10, 17, 40), PID: 3030, RemoteHost: "192.168.5.2", Sources: []string{SourceUtmp}},
		}, ParseWho(out, now))
	})

	t.Run("gnu who, ISO time", func(t *testing.T) {
		// Measured: Ubuntu 24.04.5, GNU coreutils 9.4, 2026-12-10, `who -u`
		// and `who` under LANG=C.UTF-8 and TZ=UTC0 (time shifted to UTC).
		assert.Equal(t, []Session{
			{User: "alice", TTY: "pts/0", LoginTime: at(12, 10, 17, 40), PID: 3030, RemoteHost: "192.168.5.2", Sources: []string{SourceUtmp}},
		}, ParseWho("alice    pts/0        2026-12-10 17:40   .          3030 (192.168.5.2)\n", now))
		assert.Equal(t, []Session{
			{User: "alice", TTY: "pts/0", LoginTime: at(12, 10, 17, 40), RemoteHost: "192.168.5.2", Sources: []string{SourceUtmp}},
		}, ParseWho("alice    pts/0        Dec 10 17:40 (192.168.5.2)\n", now))
	})

	t.Run("gnu who -u, X display and old idle", func(t *testing.T) {
		// Synthetic: GNU print_line layout (src/who.c) for a graphical login
		// on display :0 and an idle terminal; no target showed this.
		out := "bob      tty2         Dec  4 08:01  old          1520 (:0)\n" +
			"carol    pts/3        Dec  9 23:59 01:05         2211 (2001:db8::7)\n"
		assert.Equal(t, []Session{
			{User: "bob", TTY: "tty2", LoginTime: at(12, 4, 8, 1), PID: 1520, Sources: []string{SourceUtmp}},
			{User: "carol", TTY: "pts/3", LoginTime: at(12, 9, 23, 59), PID: 2211, RemoteHost: "2001:db8::7", Sources: []string{SourceUtmp}},
		}, ParseWho(out, now))
	})

	t.Run("year rolls back", func(t *testing.T) {
		// Synthetic: a login on Dec 31 read on Jan 2; no target showed this.
		jan := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
		got := ParseWho("dave     pts/1        Dec 31 22:15\n", jan)
		require.Len(t, got, 1)
		assert.Equal(t, time.Date(2026, 12, 31, 22, 15, 0, 0, time.UTC), got[0].LoginTime)
		// Feb 29 is valid only in a leap year, so 2028's goes back to 2024
		// when read in 2027.
		got = ParseWho("dave     pts/1        Feb 29 09:00\n", jan)
		assert.Equal(t, time.Date(2024, 2, 29, 9, 0, 0, 0, time.UTC), got[0].LoginTime)
	})

	t.Run("busybox who", func(t *testing.T) {
		// Synthetic: BusyBox who (coreutils/who.c printf "%-15s %-15s %-7s
		// %-16.16s %s"), which prints idle before the ctime-style login time
		// and the host without parentheses; no target showed this.
		out := "root            tty1            old     Dec  4 21:07:33  \n" +
			"alice           pts/0           00:03   Dec 10 17:01:02  10.0.0.9\n"
		assert.Equal(t, []Session{
			{User: "root", TTY: "tty1", LoginTime: time.Date(2026, 12, 4, 21, 7, 33, 0, time.UTC), Sources: []string{SourceUtmp}},
			{User: "alice", TTY: "pts/0", LoginTime: time.Date(2026, 12, 10, 17, 1, 2, 0, time.UTC), RemoteHost: "10.0.0.9", Sources: []string{SourceUtmp}},
		}, ParseWho(out, now))
	})

	t.Run("freebsd who -u", func(t *testing.T) {
		// Synthetic: FreeBSD who(1) -u adds the idle time but no PID; no
		// target showed this.
		assert.Equal(t, []Session{
			{User: "alice", TTY: "pts/0", LoginTime: at(12, 10, 9, 5), RemoteHost: "192.0.2.4", Sources: []string{SourceUtmp}},
		}, ParseWho("alice            pts/0        Dec 10 09:05   .   (192.0.2.4)\n", now))
	})

	t.Run("solaris who -u", func(t *testing.T) {
		// Measured: Solaris 11.4.86, OCI, 2026-12-10, `env LC_ALL=C TZ=UTC0
		// who -u` with one SSH login. Solaris separates the host with a tab.
		// The client address is replaced with a documentation address.
		assert.Equal(t, []Session{
			{User: "opc", TTY: "pts/1", LoginTime: at(12, 10, 17, 46), PID: 3717, RemoteHost: "198.51.100.7", Sources: []string{SourceUtmp}},
		}, ParseWho("opc        pts/1        Dec 10 17:46   .     3717\t(198.51.100.7)\n", now))
	})

	t.Run("unparsable time keeps the user", func(t *testing.T) {
		// Synthetic: a format this parser does not know still reports the
		// user and terminal, so loggedIn sees the login; no target showed this.
		assert.Equal(t, []Session{
			{User: "erin", TTY: "pts/4", Sources: []string{SourceUtmp}},
			{User: "frank", Sources: []string{SourceUtmp}},
		}, ParseWho("erin     pts/4        yesterday\nfrank\n\n", now))
	})

	t.Run("empty", func(t *testing.T) {
		// Measured: Ubuntu 26.04.1, uutils who 0.10.0, 2026-12-10: no utmp,
		// so `who -u` prints nothing and exits 0.
		assert.Empty(t, ParseWho("", now))
	})
}

func TestParseQueryUser(t *testing.T) {
	// Synthetic: column layout of the Windows Server `query user` reference
	// page, with an active console session, a disconnected session without
	// a session name, and an RDP session; no Windows target was scanned.
	out := " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n" +
		">administrator         console             1  Active      none   12/10/2026 9:13 AM\n" +
		" bob                                       2  Disc           5   12/9/2026 3:00 PM\n" +
		" carol                 rdp-tcp#0           3  Active          .  12/10/2026 10:01 AM\n"
	assert.Equal(t, []Session{
		{ID: "1", User: "administrator", TTY: "console", State: "Active", Sources: []string{SourceWindows}},
		{ID: "2", User: "bob", State: "Disc", Sources: []string{SourceWindows}},
		{ID: "3", User: "carol", TTY: "rdp-tcp#0", State: "Active", Sources: []string{SourceWindows}},
	}, ParseQueryUser(out))

	// Synthetic: a German header and a row without columns after the name;
	// no Windows target was scanned.
	assert.Equal(t, []Session{
		{User: "dora", Sources: []string{SourceWindows}},
	}, ParseQueryUser(" BENUTZERNAME          SITZUNGSNAME       ID  STATUS  LEERLAUF   ANMELDEZEIT\n dora\n"))
	assert.Empty(t, ParseQueryUser(""))
}

func TestMerge(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 45, 0, 0, time.UTC)

	t.Run("ubuntu 24.04: utmp entry joins its logind session by leader", func(t *testing.T) {
		// Measured: Ubuntu 24.04.5, 2026-12-10. Session 8 is an SSH login
		// without a terminal (logind only); session 9 an SSH login with
		// pts/0, whose leader 3030 is the utmp process.
		s8, ok := ParseLogindSession("8", readTestdata(t, "ubuntu2404-ssh-nopty-8"))
		require.True(t, ok)
		s9, ok := ParseLogindSession("9", readTestdata(t, "ubuntu2404-ssh-pty-9"))
		require.True(t, ok)
		utmp := ParseWho("alice    pts/0        Dec 10 17:40   .          3030 (192.168.5.2)\n", now)
		got := Merge([]Session{s8, s9}, utmp, func(int64) string { t.Fatal("scope lookup not needed"); return "" })
		require.Len(t, got, 2)
		assert.Equal(t, s8, got[0])
		assert.Equal(t, Session{
			ID: "9", User: "alice", TTY: "pts/0", RemoteHost: "192.168.5.2", LoginTime: usec(1796924418869553),
			PID: 3030, Type: "tty", Class: "user", State: "active", Sources: []string{SourceLogind, SourceUtmp},
		}, got[1])
	})

	t.Run("join by cgroup scope", func(t *testing.T) {
		// Synthetic: the utmp process is not the session leader but runs in
		// the session's scope; no target showed this.
		s9, _ := ParseLogindSession("9", readTestdata(t, "ubuntu2404-ssh-pty-9"))
		utmp := []Session{{User: "alice", TTY: "pts/0", PID: 3078, Sources: []string{SourceUtmp}}}
		got := Merge([]Session{s9}, utmp, func(pid int64) string {
			if pid == 3078 {
				return "9"
			}
			return ""
		})
		require.Len(t, got, 1)
		assert.Equal(t, "pts/0", got[0].TTY)
		assert.Equal(t, []string{SourceLogind, SourceUtmp}, got[0].Sources)
		assert.Equal(t, usec(1796924418869553), got[0].LoginTime, "logind's time wins")
	})

	t.Run("join by terminal, other user and second entry stay apart", func(t *testing.T) {
		// Synthetic: a console login on tty1, a second utmp entry for the same
		// terminal, and a utmp login of another user; no target showed this.
		logind := []Session{{ID: "1", User: "bob", TTY: "tty1", PID: 812, Sources: []string{SourceLogind}}}
		utmp := []Session{
			{User: "bob", TTY: "tty1", PID: 900, Sources: []string{SourceUtmp}},
			{User: "bob", TTY: "tty1", PID: 901, Sources: []string{SourceUtmp}},
			{User: "carol", TTY: "pts/1", PID: 812, Sources: []string{SourceUtmp}},
		}
		got := Merge(logind, utmp, nil)
		require.Len(t, got, 3)
		assert.Equal(t, []string{SourceLogind, SourceUtmp}, got[0].Sources)
		assert.Equal(t, int64(812), got[0].PID)
		assert.Equal(t, utmp[1], got[1])
		assert.Equal(t, utmp[2], got[2])
		assert.Equal(t, []string{SourceLogind}, logind[0].Sources, "the input is not modified")
	})
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package loginsession parses the records of current login sessions:
// systemd-logind session files, `who` output (utmp) and Windows
// `query user` output, and merges the logind and utmp views of one login.
package loginsession

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Sources of a session record.
const (
	SourceLogind  = "logind"
	SourceUtmp    = "utmp"
	SourceWindows = "windows"
)

// Session is one login session. Zero values mean the source did not say.
type Session struct {
	// ID is the logind session ID or the Windows session ID.
	ID         string
	User       string
	TTY        string
	RemoteHost string
	LoginTime  time.Time
	// PID is the logind session leader or the utmp login process.
	PID     int64
	Type    string
	Class   string
	State   string
	Sources []string
}

// ParseLogindSession parses a file from /run/systemd/sessions, as written by
// session_save() in systemd's src/login/logind-session.c. The second result
// is false when the session is not a login: the systemd --user manager
// (CLASS=manager), greeters, lock screens and background sessions are not,
// and a session in STATE=closing belongs to a user who has logged out.
func ParseLogindSession(id, content string) (Session, bool) {
	s := Session{ID: id, Sources: []string{SourceLogind}}
	for line := range strings.SplitSeq(content, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = unquoteEnvValue(val)
		switch key {
		case "USER":
			s.User = val
		case "TTY":
			s.TTY = val
		case "REMOTE_HOST":
			s.RemoteHost = val
		case "LEADER":
			s.PID, _ = strconv.ParseInt(val, 10, 64)
		case "REALTIME":
			if usec, err := strconv.ParseInt(val, 10, 64); err == nil && usec > 0 {
				s.LoginTime = time.UnixMicro(usec).UTC()
			}
		case "TYPE":
			s.Type = val
		case "CLASS":
			s.Class = val
		case "STATE":
			s.State = val
		}
	}
	if s.User == "" || s.State == "closing" {
		return s, false
	}
	// user, user-early, user-incomplete, user-light; older systemd may omit CLASS.
	if s.Class != "" && !strings.HasPrefix(s.Class, "user") {
		return s, false
	}
	return s, true
}

// unquoteEnvValue reverses env_file_fputs_escaped (src/basic/env-file.c): a
// value with whitespace, control or shell-special characters is written in
// double quotes, with a backslash before each of " \ ` $.
func unquoteEnvValue(v string) string {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return v
	}
	v = v[1 : len(v)-1]
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// CgroupSessionID returns the logind session ID from the content of
// /proc/<pid>/cgroup, the <id> of a `session-<id>.scope` path segment, for
// both the cgroup v2 line (`0::/user.slice/.../session-7.scope`) and the v1
// name=systemd line.
func CgroupSessionID(content string) string {
	for line := range strings.SplitSeq(content, "\n") {
		idx := strings.LastIndex(line, ":")
		if idx < 0 {
			continue
		}
		for seg := range strings.SplitSeq(line[idx+1:], "/") {
			if id, ok := strings.CutPrefix(seg, "session-"); ok {
				if id, ok = strings.CutSuffix(id, ".scope"); ok && id != "" {
					return id
				}
			}
		}
	}
	return ""
}

var (
	reClock   = regexp.MustCompile(`^\d{1,2}:\d{2}(:\d{2})?$`)
	reISODate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reDigits  = regexp.MustCompile(`^\d+$`)
	reDisplay = regexp.MustCompile(`^:\d+(\.\d+)?$`)
)

// ParseWho parses `who` or `who -u` output. Every non-empty line is a
// session of the user in its first column, with the terminal in the second;
// the rest is read when it has one of these shapes:
//
//	GNU, uutils, BSD, Solaris, AIX: NAME LINE TIME [IDLE PID] [(COMMENT)]
//	BusyBox:                        NAME LINE IDLE TIME [HOST]
//
// TIME is `Dec  4 21:07` (C locale), `2026-12-04 21:07` (GNU and uutils in
// other locales) or `Dec  4 21:07:33` (BusyBox). The time is read as UTC,
// so run `who` with TZ=UTC0. Without a year in the output, the year is the
// latest one that does not put the login after now. FreeBSD's IDLE comes
// without a PID. A comment that is an X display (`:0`) is not a remote host.
func ParseWho(out string, now time.Time) []Session {
	var res []Session
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		s := Session{User: f[0], Sources: []string{SourceUtmp}}
		if len(f) < 2 {
			res = append(res, s)
			continue
		}
		s.TTY = f[1]
		rest := f[2:]
		// BusyBox prints the idle time before the login time.
		if len(rest) > 1 && isIdle(rest[0]) && isMonth(rest[1]) {
			rest = rest[1:]
		}
		t, n := parseWhoTime(rest, now)
		s.LoginTime = t
		rest = rest[n:]
		if n > 0 && len(rest) > 0 && isIdle(rest[0]) {
			rest = rest[1:]
		}
		if n > 0 && len(rest) > 0 && reDigits.MatchString(rest[0]) {
			s.PID, _ = strconv.ParseInt(rest[0], 10, 64)
			rest = rest[1:]
		}
		if n > 0 && len(rest) > 0 {
			host := strings.Join(rest, " ")
			if strings.HasPrefix(host, "(") && strings.HasSuffix(host, ")") {
				host = host[1 : len(host)-1]
			}
			if !reDisplay.MatchString(host) {
				s.RemoteHost = host
			}
		}
		res = append(res, s)
	}
	return res
}

func isIdle(s string) bool {
	return s == "." || s == "old" || s == "?" || reClock.MatchString(s)
}

func isMonth(s string) bool {
	_, err := time.Parse("Jan", s)
	return err == nil
}

// parseWhoTime reads the login time at the start of f and returns it with the
// number of fields it used, or a zero time and 0.
func parseWhoTime(f []string, now time.Time) (time.Time, int) {
	if len(f) >= 2 && reISODate.MatchString(f[0]) && reClock.MatchString(f[1]) {
		t, err := time.Parse("2006-01-02 15:04", f[0]+" "+f[1][:5])
		if err != nil {
			return time.Time{}, 0
		}
		return t, 2
	}
	if len(f) < 3 || !isMonth(f[0]) || !reClock.MatchString(f[2]) {
		return time.Time{}, 0
	}
	md, err := time.Parse("Jan 2", f[0]+" "+f[1])
	if err != nil {
		return time.Time{}, 0
	}
	hm, err := time.Parse("15:04:05", strings.Join(strings.SplitN(f[2]+":00", ":", 4)[:3], ":"))
	if err != nil {
		return time.Time{}, 0
	}
	now = now.UTC()
	// A day ahead allows for clock skew between scanner and target. Feb 29
	// only exists in leap years, so walk back until the date is valid.
	for y := now.Year(); y > now.Year()-8; y-- {
		t := time.Date(y, md.Month(), md.Day(), hm.Hour(), hm.Minute(), hm.Second(), 0, time.UTC)
		if t.Month() == md.Month() && !t.After(now.Add(24*time.Hour)) {
			return t, 3
		}
	}
	return time.Time{}, 3
}

// ParseQueryUser parses Windows `query user` output:
//
//	 USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME
//	>alice                 console             1  Active      none   12/10/2026 9:13 AM
//	 bob                                       2  Disc           5   12/9/2026 3:00 PM
//
// The first line is the header, translated with the system language. The
// current session is marked with ">", and a disconnected session has no
// SESSIONNAME. LOGON TIME is printed in the system locale and local time
// zone, so it is not read.
func ParseQueryUser(out string) []Session {
	var res []Session
	for i, line := range strings.Split(out, "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name := strings.TrimLeft(f[0], "> ")
		if name == "" {
			continue
		}
		s := Session{User: name, Sources: []string{SourceWindows}}
		rest := f[1:]
		if len(rest) > 0 && !reDigits.MatchString(rest[0]) {
			s.TTY = rest[0]
			rest = rest[1:]
		}
		if len(rest) > 0 && reDigits.MatchString(rest[0]) {
			s.ID = rest[0]
			rest = rest[1:]
			if len(rest) > 0 {
				s.State = rest[0]
			}
		}
		res = append(res, s)
	}
	return res
}

// Merge combines the logind and utmp records of the current logins. A utmp
// entry belongs to a logind session of the same user when its process is the
// session leader, when both name the same terminal, or when its process runs
// in the session's cgroup scope; scopeOf returns that session ID for a pid,
// or "". The entry then fills the terminal, remote host and login time the
// logind record lacks (logind records no terminal for SSH logins). A logind
// session takes at most one utmp entry. Entries that match no session are
// returned as their own sessions, after the logind ones.
func Merge(logind, utmp []Session, scopeOf func(pid int64) string) []Session {
	res := make([]Session, len(logind))
	copy(res, logind)
	taken := make([]bool, len(res))

	find := func(u Session) int {
		for i := range res {
			if !taken[i] && res[i].User == u.User && u.PID > 0 && res[i].PID == u.PID {
				return i
			}
		}
		for i := range res {
			if !taken[i] && res[i].User == u.User && u.TTY != "" && res[i].TTY == u.TTY {
				return i
			}
		}
		if u.PID > 0 && scopeOf != nil && len(res) > 0 {
			if id := scopeOf(u.PID); id != "" {
				for i := range res {
					if !taken[i] && res[i].User == u.User && res[i].ID == id {
						return i
					}
				}
			}
		}
		return -1
	}

	var extra []Session
	for _, u := range utmp {
		i := find(u)
		if i < 0 {
			extra = append(extra, u)
			continue
		}
		taken[i] = true
		s := &res[i]
		if s.TTY == "" {
			s.TTY = u.TTY
		}
		if s.RemoteHost == "" {
			s.RemoteHost = u.RemoteHost
		}
		if s.LoginTime.IsZero() {
			s.LoginTime = u.LoginTime
		}
		s.Sources = append(append([]string{}, s.Sources...), SourceUtmp)
	}
	return append(res, extra...)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/loginsession"
	"go.mondoo.com/mql/types"
)

// logindSessionsDir holds one file per systemd-logind session.
const logindSessionsDir = "/run/systemd/sessions"

// whoCommand prints utmp times in UTC and in the C locale's `Dec  4 21:07`
// form; `-u` adds the login process ID. env sets the variables where sudo
// may refuse a leading VAR=value. BusyBox `who` has no -u, so plain `who` is
// the fallback.
const (
	whoCommand       = "env LC_ALL=C TZ=UTC0 who -u"
	whoCommandNoPids = "env LC_ALL=C TZ=UTC0 who"
)

type mqlSessionsInternal struct {
	once    sync.Once
	records []loginsession.Session
	err     error
}

// currentSessions returns the login sessions, read once per scan and shared
// by sessions and every user's loggedIn.
func currentSessions(runtime *plugin.Runtime) ([]loginsession.Session, error) {
	raw, err := CreateResource(runtime, "sessions", nil)
	if err != nil {
		return nil, err
	}
	x := raw.(*mqlSessions)
	x.once.Do(func() {
		x.records, x.err = readSessions(runtime, runtime.Connection.(shared.Connection))
	})
	return x.records, x.err
}

func (x *mqlSessions) list() ([]any, error) {
	records, err := currentSessions(x.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i, s := range records {
		r, err := CreateResource(x.MqlRuntime, "session", map[string]*llx.RawData{
			"__id":       llx.StringData(sessionID(i, s)),
			"id":         optString(s.ID),
			"userName":   llx.StringData(s.User),
			"tty":        optString(s.TTY),
			"remoteHost": optString(s.RemoteHost),
			"loginTime":  optTime(s.LoginTime),
			"pid":        optInt(s.PID),
			"type":       optString(s.Type),
			"class":      optString(s.Class),
			"state":      optString(s.State),
			"sources":    llx.ArrayData(llx.TArr2Raw(s.Sources), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// sessionID builds a session's __id. utmp records have no ID, and two
// entries may share a terminal, so they carry their position in the list.
func sessionID(i int, s loginsession.Session) string {
	if s.ID != "" {
		return "session/" + s.Sources[0] + "/" + s.ID
	}
	return "session/" + s.Sources[0] + "/" + strconv.Itoa(i) + "/" + s.User + "/" + s.TTY
}

func optString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func optInt(i int64) *llx.RawData {
	if i <= 0 {
		return llx.NilData
	}
	return llx.IntData(i)
}

func optTime(t time.Time) *llx.RawData {
	if t.IsZero() {
		return llx.NilData
	}
	return llx.TimeData(t)
}

func (s *mqlSession) user() (*mqlUser, error) {
	return localAccount(s.MqlRuntime, s.UserName.Data, &s.User)
}

// localAccount resolves a recorded user name to its local account, and marks
// field null when there is none.
func localAccount(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlUser]) (*mqlUser, error) {
	raw, err := CreateResource(runtime, "users", nil)
	if err != nil {
		return nil, err
	}
	users := raw.(*mqlUsers)
	if err := users.refreshCache(nil); err != nil {
		return nil, err
	}
	if u, ok := users.usersByName[name]; ok {
		return u, nil
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func readSessions(runtime *plugin.Runtime, conn shared.Connection) ([]loginsession.Session, error) {
	pf := conn.Asset().Platform
	if pf.IsFamily("windows") {
		out, ok, err := runSessionCommand(runtime, "query user")
		if err != nil {
			return nil, err
		}
		// `query user` exits 1 when there is no session at all.
		if !ok {
			return []loginsession.Session{}, nil
		}
		return loginsession.ParseQueryUser(out), nil
	}

	// Hosts without utmp (Ubuntu 26.04 and later, whose uutils `who` reads
	// only utmp) record logins only in logind. Hosts whose logins skip
	// pam_systemd record them only in utmp. Take the union of both.
	var logind []loginsession.Session
	if pf.IsFamily("linux") {
		var err error
		logind, err = logindSessions(conn.FileSystem())
		if err != nil {
			return nil, err
		}
	}

	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		if logind == nil {
			return nil, errors.New("cannot determine logged-in users without command execution")
		}
		return logind, nil
	}

	utmp, err := whoSessions(runtime)
	if err != nil {
		if logind != nil {
			return logind, nil
		}
		return nil, err
	}
	if logind == nil {
		return utmp, nil
	}
	return loginsession.Merge(logind, utmp, func(pid int64) string {
		data, err := afero.ReadFile(conn.FileSystem(), "/proc/"+strconv.FormatInt(pid, 10)+"/cgroup")
		if err != nil {
			return ""
		}
		return loginsession.CgroupSessionID(string(data))
	}), nil
}

// whoSessions reads utmp through `who -u`, or plain `who` where -u is not
// supported. A failed `who` is an error, never "nobody logged in".
func whoSessions(runtime *plugin.Runtime) ([]loginsession.Session, error) {
	out, ok, err := runSessionCommand(runtime, whoCommand)
	if err == nil && !ok {
		out, ok, err = runSessionCommand(runtime, whoCommandNoPids)
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("cannot determine logged-in users: " + out)
	}
	return loginsession.ParseWho(out, time.Now()), nil
}

// runSessionCommand runs a command and returns its standard output, or with
// ok false a description of the non-zero exit.
func runSessionCommand(runtime *plugin.Runtime, command string) (string, bool, error) {
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(command),
	})
	if err != nil {
		return "", false, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return "", false, exit.Error
	}
	if exit.Data != 0 {
		return "'" + command + "' exited with " + strconv.FormatInt(exit.Data, 10) + ": " +
			strings.TrimSpace(cmd.GetStderr().Data), false, nil
	}
	return cmd.GetStdout().Data, true, nil
}

// logindSessions reads the login sessions in /run/systemd/sessions. It
// returns nil when the directory does not exist (no systemd-logind), and an
// empty list when logind runs with no login sessions.
func logindSessions(fs afero.Fs) ([]loginsession.Session, error) {
	paths, err := globDir(fs, logindSessionsDir, "*", false)
	if err != nil {
		return nil, err
	}
	if paths == nil {
		return nil, nil
	}

	res := []loginsession.Session{}
	for _, p := range paths {
		// <id>.ref is the session's FIFO, not a session record.
		if strings.HasSuffix(p, ".ref") {
			continue
		}
		data, err := afero.ReadFile(fs, p)
		if err != nil {
			if isAbsentPath(err) {
				// The session closed between listing and reading.
				continue
			}
			return nil, classifyFsError(err)
		}
		if s, ok := loginsession.ParseLogindSession(path.Base(p), string(data)); ok {
			res = append(res, s)
		}
	}
	return res, nil
}

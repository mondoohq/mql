// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/loginsession"
	"go.mondoo.com/mql/types"
)

const (
	// loginsDefaultMax bounds the entries of a history nobody limited: btmp on
	// a server reachable from the internet grows by thousands a day.
	loginsDefaultMax = 10000
	// loginsWindow bounds how much of wtmp or btmp is read, from the end. It
	// holds more than 160,000 records.
	loginsWindow int64 = 64 << 20
)

// wtmpdbPaths are where wtmpdb keeps its database. Debian stores it in
// /var/log, with a symlink at the upstream path.
var wtmpdbPaths = []string{"/var/lib/wtmpdb/wtmp.db", "/var/log/wtmp.db"}

type mqlLoginsInternal struct {
	loginsOnce      sync.Once
	loginsRecords   []loginsession.Login
	loginsAll       []loginsession.Login // before since and max
	loginsTruncated bool
	loginsErr       error

	failuresOnce     sync.Once
	failuresRecords  []loginsession.Login
	failuresCut      bool
	failuresFetchErr error
}

func initLogins(_ *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if args["since"] == nil {
		args["since"] = llx.NilData
	}
	if args["max"] == nil || args["max"].Value == nil {
		args["max"] = llx.IntData(loginsDefaultMax)
	}
	if n, ok := args["max"].Value.(int64); !ok || n < 1 {
		return nil, nil, errors.New("logins: max must be at least 1")
	}
	return args, nil, nil
}

func (l *mqlLogins) id() (string, error) {
	since := ""
	if t := l.Since.Data; t != nil {
		since = strconv.FormatInt(t.UnixNano(), 10)
	}
	return "logins/" + since + "/" + strconv.FormatInt(l.Max.Data, 10), nil
}

// limit applies since and max to logins ordered newest first, and reports
// whether max left any out.
func (l *mqlLogins) limit(logins []loginsession.Login) ([]loginsession.Login, bool) {
	return limitLogins(logins, l.Since.Data, l.Max.Data)
}

func limitLogins(logins []loginsession.Login, since *time.Time, maxEntries int64) ([]loginsession.Login, bool) {
	if since != nil {
		for i, r := range logins {
			if r.LoginAt.Before(*since) {
				logins = logins[:i]
				break
			}
		}
	}
	if int64(len(logins)) > maxEntries {
		return logins[:maxEntries], true
	}
	return logins, false
}

// skippedInRange reports whether records left out unread could have been in
// range: not when the oldest one read is already older than since.
func skippedInRange(skipped bool, logins []loginsession.Login, since *time.Time) bool {
	if !skipped || since == nil || len(logins) == 0 {
		return skipped
	}
	return !logins[len(logins)-1].LoginAt.Before(*since)
}

func requireLoginHistory(conn shared.Connection) error {
	if pf := conn.Asset().Platform; pf == nil || !pf.IsFamily("linux") {
		return llx.NotApplicable(errors.New("the login history is read on Linux only"))
	}
	return nil
}

func (l *mqlLogins) history() ([]loginsession.Login, bool, error) {
	l.loginsOnce.Do(func() {
		l.loginsRecords, l.loginsTruncated, l.loginsErr = l.readHistory()
	})
	return l.loginsRecords, l.loginsTruncated, l.loginsErr
}

func (l *mqlLogins) readHistory() ([]loginsession.Login, bool, error) {
	conn := l.MqlRuntime.Connection.(shared.Connection)
	if err := requireLoginHistory(conn); err != nil {
		return nil, false, err
	}
	fs := conn.FileSystem()

	// A distribution that moved to wtmpdb may still ship a wtmp file, empty or
	// written by some services only, so both are always read.
	var wtmp []loginsession.Login
	skipped := false
	wtmpFound, err := readRecordFile(fs, loginsession.WtmpPath, func(f afero.File, size int64) (err error) {
		wtmp, skipped, err = loginsession.ReadWtmp(f, size, loginsWindow)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	loginsession.NewestFirst(wtmp)
	truncated := skippedInRange(skipped, wtmp, l.Since.Data)

	wtmpdb, wtmpdbFound, cut, err := readWtmpdb(fs, l.Since.Data, l.Max.Data)
	if err != nil {
		return nil, false, err
	}
	if !wtmpFound && !wtmpdbFound {
		return nil, false, llx.NotFound(fmt.Errorf(
			"the system keeps no login history: neither %s nor %s exists", loginsession.WtmpPath, wtmpdbPaths[0]))
	}

	l.loginsAll = loginsession.MergeHistory(wtmp, wtmpdb)
	res, over := l.limit(l.loginsAll)
	return res, truncated || cut || over, nil
}

func (l *mqlLogins) failed() ([]loginsession.Login, bool, error) {
	l.failuresOnce.Do(func() {
		l.failuresRecords, l.failuresCut, l.failuresFetchErr = l.readFailures()
	})
	return l.failuresRecords, l.failuresCut, l.failuresFetchErr
}

func (l *mqlLogins) readFailures() ([]loginsession.Login, bool, error) {
	conn := l.MqlRuntime.Connection.(shared.Connection)
	if err := requireLoginHistory(conn); err != nil {
		return nil, false, err
	}
	var failures []loginsession.Login
	skipped := false
	found, err := readRecordFile(conn.FileSystem(), loginsession.BtmpPath, func(f afero.File, size int64) (err error) {
		failures, skipped, err = loginsession.ReadBtmp(f, size, loginsWindow)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if !found {
		return nil, false, llx.NotFound(fmt.Errorf(
			"the system keeps no record of failed logins: %s does not exist", loginsession.BtmpPath))
	}
	loginsession.NewestFirst(failures)
	truncated := skippedInRange(skipped, failures, l.Since.Data)
	res, over := l.limit(failures)
	return res, truncated || over, nil
}

// readRecordFile opens a utmp-format file for read. found is false when it
// does not exist.
func readRecordFile(fs afero.Fs, path string, read func(f afero.File, size int64) error) (found bool, err error) {
	stat, err := fs.Stat(path)
	if err != nil {
		if isAbsentPath(err) {
			return false, nil
		}
		return false, classifyFsError(err)
	}
	if !isRegularTarget(stat) {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := fs.Open(path)
	if err != nil {
		return false, classifyFsError(err)
	}
	defer f.Close()
	if err := read(f, stat.Size()); err != nil {
		if errors.Is(err, loginsession.ErrNotUtmp) {
			return false, llx.MalformedData(fmt.Errorf("%s: %w", path, err))
		}
		return false, classifyFsError(err)
	}
	return true, nil
}

// readWtmpdb reads the newest logins in the wtmpdb database, and reports
// whether maxEntries left older ones out.
func readWtmpdb(fs afero.Fs, since *time.Time, maxEntries int64) (logins []loginsession.Login, found, cut bool, err error) {
	path := ""
	for _, p := range wtmpdbPaths {
		if _, err := fs.Stat(p); err == nil {
			path = p
			break
		} else if !isAbsentPath(err) {
			return nil, false, false, classifyFsError(err)
		}
	}
	if path == "" {
		return nil, false, false, nil
	}

	tmpDir, err := os.MkdirTemp("", "mql-wtmpdb-*")
	if err != nil {
		return nil, false, false, err
	}
	defer os.RemoveAll(tmpDir)
	local := filepath.Join(tmpDir, "wtmp.db")
	hasWAL, err := copySQLiteOffTarget(&afero.Afero{Fs: fs}, path, local, untrustedSQLiteDBMaxSize)
	if err != nil {
		return nil, false, false, err
	}
	db, err := openUntrustedSQLite(local, hasWAL)
	if err != nil {
		return nil, false, false, err
	}
	defer db.Close()
	if ok, err := untrustedSQLiteHasTable(db, "wtmp"); err != nil {
		return nil, false, false, llx.MalformedData(fmt.Errorf("%s: %w", path, err))
	} else if !ok {
		return nil, false, false, llx.MalformedData(fmt.Errorf("%s has no wtmp table", path))
	}

	from := int64(0)
	if since != nil {
		from = since.UnixMicro()
	}
	ctx, cancel := untrustedSQLiteContext()
	defer cancel()
	// Type 3 is a user login; 1 and 2 are boots and run levels. Times are
	// microseconds.
	rows, err := db.QueryContext(ctx, `SELECT substr(CAST(User AS TEXT), 1, 256), Login, COALESCE(Logout, 0),
		substr(CAST(COALESCE(TTY, '') AS TEXT), 1, 256), substr(CAST(COALESCE(RemoteHost, '') AS TEXT), 1, 256)
		FROM wtmp WHERE Type = 3 AND Login >= ? ORDER BY Login DESC, ID DESC LIMIT ?`, from, maxEntries+1)
	if err != nil {
		return nil, false, false, llx.MalformedData(fmt.Errorf("%s: %w", path, err))
	}
	defer rows.Close()
	for rows.Next() {
		var user, tty, host string
		var login, logout int64
		if err := rows.Scan(&user, &login, &logout, &tty, &host); err != nil {
			return nil, false, false, llx.MalformedData(fmt.Errorf("%s: %w", path, err))
		}
		logins = append(logins, loginsession.WtmpdbLogin(user, tty, host, login, logout))
	}
	if err := rows.Err(); err != nil {
		return nil, false, false, err
	}
	if int64(len(logins)) > maxEntries {
		return logins[:maxEntries], true, true, nil
	}
	return logins, true, false, nil
}

// loginRecordID identifies a record within its list. Two records can agree in
// every field, so it carries the position.
func (l *mqlLogins) loginRecordID(kind string, i int) *llx.RawData {
	return llx.StringData(l.__id + "/" + kind + "/" + strconv.Itoa(i))
}

// login creates the resource of the i-th login of the whole history. since and
// max only cut the end of it, so the position is the same in the list.
func (l *mqlLogins) login(i int) (plugin.Resource, error) {
	r := l.loginsAll[i]
	return CreateResource(l.MqlRuntime, "login", map[string]*llx.RawData{
		"__id":        l.loginRecordID("login", i),
		"userName":    llx.StringData(r.User),
		"tty":         optString(r.TTY),
		"remoteHost":  optString(r.RemoteHost),
		"loggedInAt":  optTime(r.LoginAt),
		"loggedOutAt": optTime(r.LogoutAt),
		"sources":     llx.ArrayData(llx.TArr2Raw(r.Sources), types.String),
	})
}

func (l *mqlLogins) list() ([]any, error) {
	records, _, err := l.history()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		o, err := l.login(i)
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (l *mqlLogins) truncated() (bool, error) {
	_, truncated, err := l.history()
	return truncated, err
}

type mqlLoginFailureInternal struct {
	logins *mqlLogins
	// record holds what was entered as the user name. It may be a password,
	// so it is never put in a field, an ID, an error or a log message.
	record loginsession.Login
	known  bool
}

func (l *mqlLogins) failures() ([]any, error) {
	records, _, err := l.failed()
	if err != nil {
		return nil, err
	}
	known, err := l.knownAccount()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i, r := range records {
		userName := llx.NilData
		if known(r.User) {
			userName = llx.StringData(r.User)
		}
		o, err := CreateResource(l.MqlRuntime, "loginFailure", map[string]*llx.RawData{
			"__id":        l.loginRecordID("failure", i),
			"userName":    userName,
			"tty":         optString(r.TTY),
			"remoteHost":  optString(r.RemoteHost),
			"attemptedAt": optTime(r.LoginAt),
		})
		if err != nil {
			return nil, err
		}
		f := o.(*mqlLoginFailure)
		f.logins, f.record, f.known = l, r, known(r.User)
		res = append(res, f)
	}
	return res, nil
}

// knownAccount returns whether a name is an account: a local one, or one that
// has logged in, which covers accounts of a directory service.
func (l *mqlLogins) knownAccount() (func(name string) bool, error) {
	raw, err := CreateResource(l.MqlRuntime, "users", nil)
	if err != nil {
		return nil, err
	}
	users := raw.(*mqlUsers)
	if err := users.refreshCache(nil); err != nil {
		return nil, err
	}
	// Without a login history only local accounts are known, and more names
	// are withheld.
	_, _, _ = l.history()
	seen := map[string]bool{}
	for _, r := range l.loginsAll {
		seen[r.User] = true
	}
	return func(name string) bool {
		return name != "" && (users.usersByName[name] != nil || seen[name])
	}, nil
}

// next returns the position of the login that followed the attempt, or -1.
func (f *mqlLoginFailure) next() (int, error) {
	if _, _, err := f.logins.history(); err != nil {
		if errors.Is(err, llx.ErrNotFound) {
			return -1, nil
		}
		return -1, err
	}
	return loginsession.NextLogin(f.logins.loginsAll, f.record), nil
}

func (f *mqlLoginFailure) possiblePassword() (bool, error) {
	if f.known || f.record.User == "" || f.record.User == loginsession.UnknownUser {
		return false, nil
	}
	if loginsession.LooksLikePassword(f.record.User) {
		return true, nil
	}
	i, err := f.next()
	if err != nil || i < 0 {
		return false, err
	}
	return !loginsession.IsMisspelling(f.record.User, f.logins.loginsAll[i].User), nil
}

func (f *mqlLoginFailure) nextLogin() (*mqlLogin, error) {
	i, err := f.next()
	if err != nil {
		return nil, err
	}
	if i < 0 {
		f.NextLogin.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	o, err := f.logins.login(i)
	if err != nil {
		return nil, err
	}
	return o.(*mqlLogin), nil
}

func (l *mqlLogins) failuresTruncated() (bool, error) {
	_, truncated, err := l.failed()
	return truncated, err
}

func (l *mqlLogin) user() (*mqlUser, error) {
	return localAccount(l.MqlRuntime, l.UserName.Data, &l.User)
}

func (l *mqlLoginFailure) user() (*mqlUser, error) {
	return localAccount(l.MqlRuntime, l.UserName.Data, &l.User)
}

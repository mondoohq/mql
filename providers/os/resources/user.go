// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/users"
	"go.mondoo.com/mql/utils/multierr"
)

func (x *mqlUser) id() (string, error) {
	var id string
	if len(x.Sid.Data) > 0 {
		id = x.Sid.Data
	} else {
		id = strconv.FormatInt(x.Uid.Data, 10)
	}

	return "user/" + id + "/" + x.Name.Data, nil
}

func initUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) != 1 {
		return args, nil, nil
	}

	// if user is only initialized with a name or uid, we will try to look it up
	rawName, nameOk := args["name"]
	rawUID, idOk := args["uid"]
	if !nameOk && !idOk {
		return args, nil, nil
	}

	raw, err := CreateResource(runtime, "users", nil)
	if err != nil {
		return nil, nil, errors.New("cannot get list of users: " + err.Error())
	}
	users := raw.(*mqlUsers)

	if err := users.refreshCache(nil); err != nil {
		return nil, nil, err
	}

	if nameOk {
		name, ok := rawName.Value.(string)
		if !ok {
			return nil, nil, errors.New("cannot detect user, invalid type for name (expected string)")
		}
		user, ok := users.usersByName[name]
		if !ok {
			return nil, nil, errors.New("cannot find user with name '" + name + "'")
		}
		return nil, user, nil
	}

	if idOk {
		id, ok := rawUID.Value.(int64)
		if !ok {
			return nil, nil, errors.New("cannot detect user, invalid type for name (expected int)")
		}
		user, ok := users.usersByID[id]
		if !ok {
			return nil, nil, errors.New("cannot find user with UID '" + strconv.Itoa(int(id)) + "'")
		}
		return nil, user, nil
	}

	return nil, nil, errors.New("cannot find user, no search criteria provided")
}

// group resolves the user's primary group. It is null when no group has the
// user's gid: a stale passwd entry, or Windows, where local accounts carry no
// primary group ID (gid is -1) and no group can be matched to one.
func (x *mqlUser) group(gid int64) (*mqlGroup, error) {
	raw, err := CreateResource(x.MqlRuntime, "groups", nil)
	if err != nil {
		return nil, errors.New("cannot get groups info for user: " + err.Error())
	}
	groups := raw.(*mqlGroups)
	g, err := groups.findID(gid)
	if err != nil {
		var notFound resources.NotFoundError
		if errors.As(err, &notFound) {
			x.Group.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return g, nil
}

func (u *mqlUser) authorizedkeys(home string) (*mqlAuthorizedkeys, error) {
	// TODO: we may need to handle ".ssh/authorized_keys2" too
	authorizedKeysPath := path.Join(home, ".ssh", "authorized_keys")
	ak, err := NewResource(u.MqlRuntime, "authorizedkeys", map[string]*llx.RawData{
		"path": llx.StringData(authorizedKeysPath),
	})
	if err != nil {
		return nil, err
	}
	return ak.(*mqlAuthorizedkeys), nil
}

// ntuserDat resolves the on-disk per-user registry hive at <home>\NTUSER.DAT for
// Windows accounts, so resources like registrykey can read a user's HKCU even
// when the user is not logged in. Empty on non-Windows platforms or when the home
// directory is unknown.
func (u *mqlUser) ntuserDat(home string) (string, error) {
	conn, ok := u.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return "", nil
	}
	pf := conn.Asset().Platform
	if pf == nil || !pf.IsFamily("windows") {
		return "", nil
	}
	if home == "" {
		return "", nil
	}
	return strings.TrimRight(home, `\`) + `\NTUSER.DAT`, nil
}

type mqlUsersInternal struct {
	lock        sync.Mutex
	usersByID   map[int64]*mqlUser
	usersByName map[string]*mqlUser
	// usersBySid indexes the users that have a SID (Windows).
	usersBySid map[string]*mqlUser

	uidRangeOnce sync.Once
	uidRange     uidRange
	uidRangeErr  error

	loggedInOnce sync.Once
	loggedIn     map[string]bool
	loggedInErr  error
}

func (x *mqlUsers) list() ([]any, error) {
	x.lock.Lock()
	defer x.lock.Unlock()

	// in the unlikely case that we get called twice into the same method,
	// any subsequent calls are locked until user detection finishes; at this point
	// we only need to return a non-nil error field and it will pull the data from cache
	if x.usersByID != nil {
		return nil, nil
	}

	conn := x.MqlRuntime.Connection.(shared.Connection)
	um, err := users.ResolveManager(conn)
	if err != nil {
		return nil, multierr.Wrap(err, "cannot resolve users manager")
	}
	if um == nil {
		return nil, errors.New("cannot find users manager")
	}

	users, err := um.List()
	if err != nil {
		return nil, multierr.Wrap(err, "could not retrieve users list")
	}

	res := make([]any, 0, len(users))
	for i := range users {
		user := users[i]
		enabled := llx.BoolData(user.Enabled)
		if user.EnabledUnknown {
			enabled = llx.NilData
		}
		nu, err := CreateResource(x.MqlRuntime, "user", map[string]*llx.RawData{
			"name":    llx.StringData(user.Name),
			"uid":     llx.IntData(user.Uid),
			"gid":     llx.IntData(user.Gid),
			"sid":     llx.StringData(user.Sid),
			"home":    llx.StringData(user.Home),
			"shell":   llx.StringData(user.Shell),
			"enabled": enabled,
		})
		if err != nil {
			return nil, err
		}

		res = append(res, nu)
	}

	return res, x.refreshCache(res)
}

// refreshCache publishes the account indexes. The caller must hold x.lock when
// all is non-nil. With nil, it reads GetList before acquiring the lock itself.
func (x *mqlUsers) refreshCache(all []any) error {
	if all == nil {
		raw := x.GetList()
		if raw.Error != nil {
			return raw.Error
		}
		// list() publishes the indexes while holding this lock. A recording
		// can supply List without indexes, so initialize that case once here.
		// Completed indexes are immutable; a profile-only reader may copy them
		// under TryLock without racing a redundant refresh.
		x.lock.Lock()
		defer x.lock.Unlock()
		if x.usersByID != nil {
			return nil
		}
		all = raw.Data
	}

	x.usersByID = map[int64]*mqlUser{}
	x.usersByName = map[string]*mqlUser{}
	x.usersBySid = map[string]*mqlUser{}

	for i := range all {
		u := all[i].(*mqlUser)
		// The first entry wins, as in getpw*/getgr*: an alias that shares an ID
		// or name with an earlier entry (a second UID 0 account) must not
		// rename the owner of every file with that ID.
		//
		// A negative ID is not an ID: Windows accounts have none and report -1,
		// as do files whose owner could not be read. Indexing it would make
		// every lookup of -1 return whichever account was listed first.
		if _, ok := x.usersByID[u.Uid.Data]; !ok && u.Uid.Data >= 0 {
			x.usersByID[u.Uid.Data] = u
		}
		if _, ok := x.usersByName[u.Name.Data]; !ok {
			x.usersByName[u.Name.Data] = u
		}
		if u.Sid.Data != "" {
			if _, ok := x.usersBySid[u.Sid.Data]; !ok {
				x.usersBySid[u.Sid.Data] = u
			}
		}
	}

	return nil
}

func (x *mqlUsers) findID(id int64) (*mqlUser, error) {
	if x := x.GetList(); x.Error != nil {
		return nil, x.Error
	}

	res, ok := x.usersByID[id]
	if !ok {
		return nil, resources.NotFoundError{Resource: "user", ID: strconv.Itoa(int(id))}
	}
	return res, nil
}

// loggedInUsers returns the set of currently logged-in usernames, read once
// per scan and shared by every user (e.g. users.list { loggedIn }).
func loggedInUsers(runtime *plugin.Runtime, conn shared.Connection) (map[string]bool, error) {
	raw, err := CreateResource(runtime, "users", nil)
	if err != nil {
		return nil, err
	}
	x := raw.(*mqlUsers)
	x.loggedInOnce.Do(func() {
		x.loggedIn, x.loggedInErr = readLoggedInUsers(runtime, conn)
	})
	return x.loggedIn, x.loggedInErr
}

// logindSessionsDir holds one file per systemd-logind session.
const logindSessionsDir = "/run/systemd/sessions"

func readLoggedInUsers(runtime *plugin.Runtime, conn shared.Connection) (map[string]bool, error) {
	pf := conn.Asset().Platform
	if pf.IsFamily("windows") {
		return commandLoggedInUsers(runtime, "query user", true)
	}

	// Hosts without utmp (Ubuntu 26.04 and later, whose uutils `who` reads
	// only utmp) record logins only in logind. Hosts whose logins skip
	// pam_systemd record them only in utmp. Take the union of both.
	var logind map[string]bool
	if pf.IsFamily("linux") {
		var err error
		logind, err = logindLoggedInUsers(conn.FileSystem())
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

	users, err := commandLoggedInUsers(runtime, "who", false)
	if err != nil {
		if logind != nil {
			return logind, nil
		}
		return nil, err
	}
	for name := range logind {
		users[name] = true
	}
	return users, nil
}

// logindLoggedInUsers reads the users with a login session from
// /run/systemd/sessions. It returns nil when the directory does not exist
// (no systemd-logind), and an empty map when logind runs with no sessions.
func logindLoggedInUsers(fs afero.Fs) (map[string]bool, error) {
	paths, err := globDir(fs, logindSessionsDir, "*", false)
	if err != nil {
		return nil, err
	}
	if paths == nil {
		return nil, nil
	}

	users := map[string]bool{}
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
		if name, ok := parseLogindSession(string(data)); ok {
			users[name] = true
		}
	}
	return users, nil
}

// parseLogindSession returns the user of a logind session file if the
// session is a login. The systemd --user manager (CLASS=manager), greeters,
// lock screens and background sessions are not logins, and a session in
// STATE=closing belongs to a user who has logged out.
func parseLogindSession(content string) (string, bool) {
	var user, class, state string
	for line := range strings.SplitSeq(content, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "USER":
			user = val
		case "CLASS":
			class = val
		case "STATE":
			state = val
		}
	}
	if user == "" || state == "closing" {
		return "", false
	}
	// user, user-early, user-incomplete; older systemd may omit CLASS.
	if class != "" && !strings.HasPrefix(class, "user") {
		return "", false
	}
	return user, true
}

// commandLoggedInUsers parses the users from `who` or, on Windows,
// `query user`. A failed `who` is an error, never "nobody logged in".
func commandLoggedInUsers(runtime *plugin.Runtime, cmdStr string, isWindows bool) (map[string]bool, error) {
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(cmdStr),
	})
	if err != nil {
		return nil, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return nil, stdout.Error
	}
	if !isWindows {
		return parseLoggedInUsers(false, exit.Data, stdout.Data, "")
	}
	// stderr only tells a failure from "nobody is logged on" on a non-zero exit
	if exit.Data == 0 {
		return parseLoggedInUsers(true, 0, stdout.Data, "")
	}
	stderr := cmd.GetStderr()
	if stderr.Error != nil {
		return nil, stderr.Error
	}
	return parseLoggedInUsers(isWindows, exit.Data, stdout.Data, stderr.Data)
}

// queryUserNoSessions reports whether `query user` said that nobody is logged
// on. It exits 1 for that, the same code it uses for a failure, so the message
// tells the two apart: "No User exists for *" in English. The message is
// translated on other display languages, but it is always one line that
// echoes the `*` the command queried for as a word of its own, which an error
// message does not.
func queryUserNoSessions(exit int64, stdout, stderr string) bool {
	if exit != 1 || strings.TrimSpace(stdout) != "" {
		return false
	}
	msg := strings.TrimSpace(stderr)
	if strings.HasPrefix(msg, "No User exists for ") {
		return true
	}
	if msg == "" || strings.ContainsAny(msg, "\r\n") {
		return false
	}
	return slices.Contains(strings.Fields(msg), "*")
}

// parseLoggedInUsers reads the output of `who`, or of `query user` on Windows,
// into the set of logged-in user names.
//
// A failed `who` is an error, never "nobody logged in". On Windows a non-zero
// exit is an error unless `query user` said nobody is logged on: query.exe is
// missing on some editions (cmd.exe exits 9009), and reporting every user as
// logged out there would read as a measured answer.
func parseLoggedInUsers(isWindows bool, exit int64, stdout, stderr string) (map[string]bool, error) {
	if exit != 0 {
		msg := strings.TrimSpace(stderr)
		if !isWindows {
			return nil, errors.New("cannot determine logged-in users: 'who' exited with " +
				strconv.FormatInt(exit, 10) + ": " + msg)
		}
		if queryUserNoSessions(exit, stdout, stderr) {
			return map[string]bool{}, nil
		}
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		return nil, errors.New("cannot list logged-in users, query user exited with " +
			strconv.FormatInt(exit, 10) + ": " + msg)
	}

	users := map[string]bool{}
	for i, line := range strings.Split(stdout, "\n") {
		// Skip header row from "query user" on Windows
		if isWindows && i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		if isWindows {
			// Active session is prefixed with ">" (e.g., ">username")
			name = strings.TrimLeft(name, "> ")
		}
		if name != "" {
			users[name] = true
		}
	}
	return users, nil
}

func (u *mqlUser) loggedIn() (bool, error) {
	if u.Name.Error != nil {
		return false, u.Name.Error
	}

	conn := u.MqlRuntime.Connection.(shared.Connection)
	users, err := loggedInUsers(u.MqlRuntime, conn)
	if err != nil {
		return false, err
	}

	return users[u.Name.Data], nil
}

func (u *mqlUser) sshkeys() ([]any, error) {
	res := []any{}

	userSshPath := path.Join(u.Home.Data, ".ssh")

	conn := u.MqlRuntime.Connection.(shared.Connection)
	afutil := afero.Afero{Fs: conn.FileSystem()}

	// check if use ssh directory exists
	exists, err := afutil.Exists(userSshPath)
	if err != nil {
		if isAbsentPath(err) {
			return res, nil
		}
		return nil, classifyFsError(err)
	}
	if !exists {
		return res, nil
	}

	potentialPrivateKeyFiles, err := sshKeyCandidates(conn.FileSystem(), userSshPath)
	if err != nil {
		return nil, err
	}

	// iterate over files and check if the content is there
	for i := range potentialPrivateKeyFiles {
		path := potentialPrivateKeyFiles[i]
		data, err := afutil.ReadFile(path)
		if err != nil {
			return nil, err
		}

		content := string(data)

		// check if content contains PRIVATE KEY
		isPrivateKey := strings.Contains(content, "PRIVATE KEY")
		if isPrivateKey {
			info, infoErr := inspectPrivateKey(data)
			// NOTE: we use new instead of create so that the file resource is properly initialized
			upk, err := NewResource(u.MqlRuntime, "privatekey", map[string]*llx.RawData{
				"pem":       llx.StringData(content),
				"encrypted": llx.BoolData(infoErr == nil && info.Encrypted),
				"path":      llx.StringData(path),
			})
			if err != nil {
				return nil, err
			}
			pk := upk.(*mqlPrivatekey)
			pk.seedParsedKey(info, infoErr)
			res = append(res, pk)
		}
	}

	return res, nil
}

// maxSSHKeyFileSize bounds what is read from ~/.ssh. The largest private key
// OpenSSH writes (RSA 16384, PEM) is about 13 KB.
const maxSSHKeyFileSize = 1 << 20

// isSSHKeyFile reports whether the walked entry is a regular file, or a
// symlink to one, small enough to be a key.
func isSSHKeyFile(fs afero.Fs, path string, f os.FileInfo) bool {
	if f.Mode()&os.ModeSymlink != 0 {
		target, err := fs.Stat(path)
		if err != nil {
			return false
		}
		f = target
	}
	// The cat filesystem used over SSH --sudo marks a symlink by adding
	// ModeSymlink to the target's type, so ignore that bit here.
	if f.Mode().Type()&^os.ModeSymlink != 0 {
		return false
	}
	return f.Size() <= maxSSHKeyFileSize
}

// sshKeyCandidates walks dir and returns every file that may hold a private
// key: everything except public keys, known_hosts files and ssh config.
func sshKeyCandidates(fs afero.Fs, dir string) ([]string, error) {
	filter := []string{"config"}

	potentialPrivateKeyFiles := []string{}
	err := afero.Walk(fs, dir, func(path string, f os.FileInfo, err error) error {
		if err != nil {
			// v13 skipped what it could not list, so an unreadable ~/.ssh
			// looked like one holding no keys
			if !plugin.StructuredErrors() {
				return nil
			}
			return classifyFsError(err)
		}
		if f == nil || f.IsDir() {
			return nil
		}
		// Reading a FIFO blocks until a writer shows up, and a socket or
		// device cannot be read at all, so only regular files (and symlinks
		// to them) can hold a key. ssh-keygen refuses the others too.
		if !isSSHKeyFile(fs, path, f) {
			return nil
		}

		// eg. matches google_compute_known_hosts and known_hosts
		if strings.HasSuffix(f.Name(), ".pub") || strings.HasSuffix(f.Name(), "known_hosts") {
			return nil
		}

		for i := range filter {
			if f.Name() == filter[i] {
				return nil
			}
		}

		potentialPrivateKeyFiles = append(potentialPrivateKeyFiles, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return potentialPrivateKeyFiles, nil
}

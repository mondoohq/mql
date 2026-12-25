// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers/os/connection/local"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/users"
	"go.mondoo.com/mql/utils/syncx"
)

// Windows users and groups have no numeric IDs and all report -1. A user's
// primary group must then be null, not whichever group has -1 and was listed
// first, and no user or group may be found under -1.
func TestUserGroup_WindowsHasNoPrimaryGroup(t *testing.T) {
	fixturePath, err := filepath.Abs("testdata/group_dangling_member.toml")
	require.NoError(t, err)
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "centos", Family: []string{"linux", "unix"}},
	}, mock.WithPath(fixturePath))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	raw, err := CreateResource(runtime, "groups", nil)
	require.NoError(t, err)
	groups := raw.(*mqlGroups)
	require.NoError(t, groups.GetList().Error)

	raw, err = CreateResource(runtime, "users", nil)
	require.NoError(t, err)
	users := raw.(*mqlUsers)
	require.NoError(t, users.GetList().Error)

	var winGroups []any
	for _, g := range [][2]string{{"Access Control Assistance Operators", "S-1-5-32-579"}, {"Administrators", "S-1-5-32-544"}} {
		raw, err := CreateResource(runtime, "group", map[string]*llx.RawData{
			"name": llx.StringData(g[0]),
			"sid":  llx.StringData(g[1]),
			"gid":  llx.IntData(-1),
		})
		require.NoError(t, err)
		winGroups = append(winGroups, raw)
	}
	require.NoError(t, groups.refreshCache(winGroups))

	raw, err = CreateResource(runtime, "user", map[string]*llx.RawData{
		"name":    llx.StringData("mqladmin"),
		"sid":     llx.StringData("S-1-5-21-1-2-3-500"),
		"uid":     llx.IntData(-1),
		"gid":     llx.IntData(-1),
		"home":    llx.StringData(`C:\Users\mqladmin`),
		"shell":   llx.StringData(""),
		"enabled": llx.BoolData(true),
	})
	require.NoError(t, err)
	admin := raw.(*mqlUser)
	require.NoError(t, users.refreshCache([]any{admin}))

	group := admin.GetGroup()
	require.NoError(t, group.Error)
	assert.True(t, group.IsNull(), "a Windows user has no primary group, got %v", group.Data)

	_, err = groups.findID(-1)
	var notFound resources.NotFoundError
	assert.True(t, errors.As(err, &notFound), "no group has gid -1, got %v", err)
	_, err = users.findID(-1)
	assert.True(t, errors.As(err, &notFound), "no user has uid -1, got %v", err)
}

// sshd and guest on Alpine have /dev/null as their home. Looking for keys
// below it fails with ENOTDIR, which is no keys, not an error.
func TestUserKeysWithAHomeThatIsAFile(t *testing.T) {
	home := filepath.Join(t.TempDir(), "null")
	require.NoError(t, os.WriteFile(home, nil, 0o644))

	conn := local.NewConnection(0, &inventory.Config{}, &inventory.Asset{Platform: &inventory.Platform{Name: "alpine", Family: []string{"linux", "unix"}}})
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	u := &mqlUser{MqlRuntime: rt}
	u.Home = plugin.TValue[string]{Data: home, State: plugin.StateIsSet}

	keys, err := u.sshkeys()
	require.NoError(t, err)
	assert.Empty(t, keys)

	ak, err := u.authorizedkeys(home)
	require.NoError(t, err)
	list := ak.GetList()
	require.NoError(t, list.Error)
	assert.Empty(t, list.Data)
}

// typedFs reports a file type for selected paths, the way the local
// filesystem reports a FIFO, a socket or a symlink in ~/.ssh. MemMapFs can
// only hold regular files and directories.
type typedFs struct {
	afero.Fs
	lstat map[string]os.FileMode // type bits Lstat reports
	stat  map[string]os.FileMode // type bits Stat reports (symlink target)
	size  map[string]int64
}

type typedInfo struct {
	os.FileInfo
	mode os.FileMode
	size int64
}

func (i typedInfo) Mode() os.FileMode { return i.mode }
func (i typedInfo) Size() int64       { return i.size }
func (i typedInfo) IsDir() bool       { return i.mode.IsDir() }

func (f *typedFs) wrap(name string, fi os.FileInfo, modes map[string]os.FileMode) os.FileInfo {
	mode := fi.Mode()
	if m, ok := modes[name]; ok {
		mode = m | 0o600
	}
	size := fi.Size()
	if s, ok := f.size[name]; ok {
		size = s
	}
	return typedInfo{FileInfo: fi, mode: mode, size: size}
}

func (f *typedFs) Stat(name string) (os.FileInfo, error) {
	fi, err := f.Fs.Stat(name)
	if err != nil {
		return nil, err
	}
	return f.wrap(name, fi, f.stat), nil
}

func (f *typedFs) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	fi, err := f.Fs.Stat(name)
	if err != nil {
		return nil, true, err
	}
	return f.wrap(name, fi, f.lstat), true, nil
}

func TestSSHKeyCandidatesOnlyRegularFiles(t *testing.T) {
	dir := "/home/alice/.ssh"
	mem := afero.NewMemMapFs()
	for _, name := range []string{
		"id_ed25519", "fifo", "cm-socket", "link_to_key", "link_to_fifo", "dev", "huge",
	} {
		require.NoError(t, afero.WriteFile(mem, dir+"/"+name, []byte("x"), 0o600))
	}
	fs := &typedFs{
		Fs: mem,
		lstat: map[string]os.FileMode{
			dir + "/fifo":         os.ModeNamedPipe,
			dir + "/cm-socket":    os.ModeSocket,
			dir + "/link_to_key":  os.ModeSymlink,
			dir + "/link_to_fifo": os.ModeSymlink,
			dir + "/dev":          os.ModeDevice | os.ModeCharDevice,
		},
		stat: map[string]os.FileMode{
			dir + "/fifo":         os.ModeNamedPipe,
			dir + "/cm-socket":    os.ModeSocket,
			dir + "/link_to_fifo": os.ModeNamedPipe,
			dir + "/dev":          os.ModeDevice | os.ModeCharDevice,
		},
		size: map[string]int64{dir + "/huge": maxSSHKeyFileSize + 1},
	}

	got, err := sshKeyCandidates(fs, dir)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{dir + "/id_ed25519", dir + "/link_to_key"}, got)
}

// Over SSH --sudo the cat filesystem stats with `stat -L` and marks a symlink
// by adding ModeSymlink to the target's type, so a symlink to a regular file
// arrives as ModeSymlink alone and one to a FIFO as ModeSymlink|ModeNamedPipe.
func TestSSHKeyCandidatesCatFsSymlinks(t *testing.T) {
	dir := "/home/alice/.ssh"
	mem := afero.NewMemMapFs()
	for _, name := range []string{"link_to_key", "link_to_fifo"} {
		require.NoError(t, afero.WriteFile(mem, dir+"/"+name, []byte("x"), 0o600))
	}
	modes := map[string]os.FileMode{
		dir + "/link_to_key":  os.ModeSymlink,
		dir + "/link_to_fifo": os.ModeSymlink | os.ModeNamedPipe,
	}
	fs := &typedFs{Fs: mem, lstat: modes, stat: modes}

	got, err := sshKeyCandidates(fs, dir)
	require.NoError(t, err)
	assert.Equal(t, []string{dir + "/link_to_key"}, got)
}

func readLoginsessionTestdata(t *testing.T, name string) string {
	data, err := os.ReadFile(filepath.Join("loginsession", "testdata", name))
	require.NoError(t, err)
	return string(data)
}

func loggedInTestRuntime(t *testing.T, family []string, data *mock.TomlData) (*plugin.Runtime, *mock.Connection) {
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Family: family},
	}, mock.WithData(data))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}, conn
}

var logindSessionsDirEntry = &mock.MockFileData{
	Path:     "/run/systemd/sessions",
	StatData: mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755},
}

func TestLoggedInUsers(t *testing.T) {
	linux := []string{"debian", "linux", "unix"}

	t.Run("ubuntu 26.04: logind only, who prints nothing", func(t *testing.T) {
		// Measured: Ubuntu 26.04 (arm64), 2026-12-04. uutils `who` 0.10.0
		// prints nothing and exits 0 because there is no /var/run/utmp.
		rt, _ := loggedInTestRuntime(t, linux, &mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: ""}},
			Files: map[string]*mock.MockFileData{
				"/run/systemd/sessions":        logindSessionsDirEntry,
				"/run/systemd/sessions/c5":     {Path: "/run/systemd/sessions/c5", Content: readLoginsessionTestdata(t, "ubuntu2604-ssh-c5")},
				"/run/systemd/sessions/c6":     {Path: "/run/systemd/sessions/c6", Content: readLoginsessionTestdata(t, "ubuntu2604-manager-c6")},
				"/run/systemd/sessions/c5.ref": {Path: "/run/systemd/sessions/c5.ref", Content: ""},
			},
		})
		users, err := loggedInUsers(rt)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"alice": true}, users)
	})

	t.Run("ubuntu 24.04: who and logind agree", func(t *testing.T) {
		// Measured: Ubuntu 24.04.5 (arm64), 2026-12-10, GNU `who -u`.
		rt, _ := loggedInTestRuntime(t, linux, &mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: "alice    pts/0        Dec 10 17:40   .          3030 (192.168.5.2)\n"}},
			Files: map[string]*mock.MockFileData{
				"/run/systemd/sessions":   logindSessionsDirEntry,
				"/run/systemd/sessions/9": {Path: "/run/systemd/sessions/9", Content: readLoginsessionTestdata(t, "ubuntu2404-ssh-pty-9")},
			},
		})
		users, err := loggedInUsers(rt)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"alice": true}, users)
	})

	t.Run("no logind: who only", func(t *testing.T) {
		// Synthetic: a host without systemd-logind, login recorded in utmp only.
		rt, _ := loggedInTestRuntime(t, linux, &mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: "bob      tty1         Dec  4 21:07   .          812\n"}},
		})
		users, err := loggedInUsers(rt)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"bob": true}, users)
	})

	t.Run("who fails without logind", func(t *testing.T) {
		// Synthetic: `who` missing; no target showed this.
		rt, _ := loggedInTestRuntime(t, linux, &mock.TomlData{
			Commands: map[string]*mock.Command{
				whoCommand:       {Stderr: "env: 'who': No such file or directory", ExitStatus: 127},
				whoCommandNoPids: {Stderr: "env: 'who': No such file or directory", ExitStatus: 127},
			},
		})
		_, err := loggedInUsers(rt)
		assert.ErrorContains(t, err, "exited with 127")
	})

	t.Run("who fails with logind", func(t *testing.T) {
		// Synthetic: `who` missing on a logind host; no target showed this.
		rt, _ := loggedInTestRuntime(t, linux, &mock.TomlData{
			Commands: map[string]*mock.Command{
				whoCommand:       {Stderr: "env: 'who': No such file or directory", ExitStatus: 127},
				whoCommandNoPids: {Stderr: "env: 'who': No such file or directory", ExitStatus: 127},
			},
			Files: map[string]*mock.MockFileData{
				"/run/systemd/sessions":    logindSessionsDirEntry,
				"/run/systemd/sessions/c5": {Path: "/run/systemd/sessions/c5", Content: readLoginsessionTestdata(t, "ubuntu2604-ssh-c5")},
			},
		})
		users, err := loggedInUsers(rt)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"alice": true}, users)
	})

	t.Run("no platform: who only", func(t *testing.T) {
		// Synthetic: an asset whose platform was not detected; no target
		// showed this. Platform.IsFamily is nil-safe, so this takes the
		// `who` path and skips logind, as before logind support.
		conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
			Commands: map[string]*mock.Command{whoCommand: {Stdout: "bob      tty1         Dec  4 21:07   .          812\n"}},
			Files: map[string]*mock.MockFileData{
				"/run/systemd/sessions":    logindSessionsDirEntry,
				"/run/systemd/sessions/c5": {Path: "/run/systemd/sessions/c5", Content: readLoginsessionTestdata(t, "ubuntu2604-ssh-c5")},
			},
		}))
		require.NoError(t, err)
		rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		users, err := loggedInUsers(rt)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"bob": true}, users)
	})

	t.Run("windows: query user exits 1 with no session", func(t *testing.T) {
		// Synthetic: unchanged Windows behaviour, `query user` exits 1 when
		// nobody is logged in; no Windows target was scanned for this change.
		rt, _ := loggedInTestRuntime(t, []string{"windows"}, &mock.TomlData{
			Commands: map[string]*mock.Command{"query user": {Stderr: "No User exists for *", ExitStatus: 1}},
		})
		users, err := loggedInUsers(rt)
		require.NoError(t, err)
		assert.Empty(t, users)
	})
}

// A shadow file the scan may not read is a refusal with structured errors on,
// and null in v13. A user the readable file has no entry for, and a platform
// without /etc/shadow, stay null in both.
func TestUserEnabledData(t *testing.T) {
	// Measured: Ubuntu 27.04 (daily, 2026-12-10), /etc/shadow 0640
	// root:shadow, opened by a user outside the shadow group.
	denied := &fs.PathError{Op: "open", Path: "/etc/shadow", Err: fs.ErrPermission}
	// Synthetic: a platform with no /etc/shadow.
	missing := &fs.PathError{Op: "open", Path: "/etc/shadow", Err: fs.ErrNotExist}
	// Synthetic: a read that failed for another reason.
	other := fmt.Errorf("cannot read /etc/shadow: %w", errors.New("connection reset"))

	known := &users.User{Name: "mqlt_bash", Enabled: true}
	noEntry := &users.User{Name: "ldapuser", EnabledUnknown: true}
	unreadable := &users.User{Name: "mqlt_bash", EnabledUnknown: true, EnabledErr: denied}
	absent := &users.User{Name: "mqlt_bash", EnabledUnknown: true, EnabledErr: missing}
	failed := &users.User{Name: "mqlt_bash", EnabledUnknown: true, EnabledErr: other}

	t.Run("v13 behavior keeps null", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		assert.Equal(t, true, userEnabledData(known).Value)
		for _, u := range []*users.User{noEntry, unreadable, absent, failed} {
			d := userEnabledData(u)
			assert.NoError(t, d.Error)
			assert.Nil(t, d.Value)
		}
	})

	t.Run("structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		assert.Equal(t, true, userEnabledData(known).Value)

		d := userEnabledData(unreadable)
		require.Error(t, d.Error)
		assert.True(t, errors.Is(d.Error, llx.ErrForbidden), "permission denied is Forbidden")
		assert.ErrorIs(t, d.Error, fs.ErrPermission)

		for _, u := range []*users.User{noEntry, absent} {
			d := userEnabledData(u)
			assert.NoError(t, d.Error)
			assert.Nil(t, d.Value)
		}

		d = userEnabledData(failed)
		assert.Equal(t, other, d.Error, "other failures pass through unclassified")
	})
}

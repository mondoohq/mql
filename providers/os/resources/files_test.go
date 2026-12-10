// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"go.mondoo.com/mql/providers/os/fsutil"
	"regexp"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/fs"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/filesfind"
	"go.mondoo.com/mql/utils/syncx"
)

func TestFindNameMatcherIsABasenameGlob(t *testing.T) {
	m, err := findNameMatcher("*.conf")
	require.NoError(t, err, "a glob is not a regular expression")
	assert.True(t, m("/etc/c3-links/crlf.conf"))
	assert.True(t, m("/etc/c3-links/space name.conf"))
	assert.False(t, m("/etc/c3-links/crlf.conf.bak"))
	assert.False(t, m("/etc/c3-links.conf/x"), "only the last component is matched")

	m, err = findNameMatcher("in.conf")
	require.NoError(t, err)
	assert.True(t, m("/etc/c3-links/realdir/in.conf"))
	assert.False(t, m("/etc/c3-links/realdir/main.conf"), "a name is not a substring match")
	assert.False(t, m("/etc/in.confx"))

	m, err = findNameMatcher("su")
	require.NoError(t, err)
	assert.False(t, m("/usr/bin/sudo"))

	m, err = findNameMatcher("[!.]*")
	require.NoError(t, err)
	assert.True(t, m("/etc/x"))
	assert.False(t, m("/etc/.hidden"), "fnmatch's [! negation")

	m, err = findNameMatcher("")
	require.NoError(t, err)
	assert.Nil(t, m, "no name is no filter")

	_, err = findNameMatcher("[")
	assert.Error(t, err)
}

// noFindConnection is a host that runs commands but has no find, like the
// Amazon Linux 2023 and UBI micro images: its shell answers exit 127.
type noFindConnection struct {
	*fs.FileSystemConnection
}

func (noFindConnection) Capabilities() shared.Capabilities {
	return shared.Capability_File | shared.Capability_RunCommand
}

func (noFindConnection) RunCommand(command string) (*shared.Command, error) {
	return &shared.Command{
		Command:    command,
		Stdout:     &bytes.Buffer{},
		Stderr:     bytes.NewBufferString("sh: line 1: find: command not found\n"),
		ExitStatus: 127,
	}, nil
}

func TestFilesFindWithoutFindWalksTheFileSystem(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/passwd", []byte("root:x:0:0::/root:/bin/sh\n"))
	writeMemFSFile(t, mockFS, "/etc/ssh/sshd_config", []byte("PermitRootLogin no\n"))
	require.NoError(t, mockFS.Chmod("/etc/ssh/sshd_config", 0o600))
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{
		Platform: &inventory.Platform{Name: "amazonlinux", Family: []string{"redhat", "linux", "unix", "os"}},
	}, "", nil, mockFS)
	require.NoError(t, err)
	runtime := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: noFindConnection{conn},
		Callback:   &providerCallbacks{},
	}

	find := func(args map[string]*llx.RawData) []string {
		t.Helper()
		res, err := CreateResource(runtime, "files.find", args)
		require.NoError(t, err)
		list := res.(*mqlFilesFind).GetList()
		require.NoError(t, list.Error)
		paths := []string{}
		for _, f := range list.Data {
			paths = append(paths, f.(*mqlFile).Path.Data)
		}
		return paths
	}

	assert.ElementsMatch(t, []string{"/etc/passwd", "/etc/ssh/sshd_config"},
		find(map[string]*llx.RawData{"from": llx.StringData("/etc"), "type": llx.StringData("file")}))
	assert.ElementsMatch(t, []string{"/etc/ssh/sshd_config"},
		find(map[string]*llx.RawData{"from": llx.StringData("/etc"), "name": llx.StringData("sshd_*")}))
	assert.ElementsMatch(t, []string{"/etc/passwd"},
		find(map[string]*llx.RawData{"from": llx.StringData("/etc"), "type": llx.StringData("file"), "permissions": llx.IntData(0o644)}))
}

type optionFindFS struct {
	afero.Fs
	cross []bool
}

func (f *optionFindFS) FindWithOptions(from string, r *regexp.Regexp, typ string, perm *uint32, depth *int, options fsutil.FindOptions) ([]string, error) {
	f.cross = append(f.cross, options.CrossFileSystems)
	return []string{"/etc/example.conf"}, nil
}
func TestFilesFindForwardsMountScope(t *testing.T) {
	for _, cross := range []bool{false, true} {
		f := &optionFindFS{Fs: afero.NewMemMapFs()}
		rt := memFSRuntime(t, f)
		res, err := CreateResource(rt, "files.find", map[string]*llx.RawData{"from": llx.StringData("/etc"), "xdev": llx.BoolData(cross)})
		require.NoError(t, err)
		found, err := res.(*mqlFilesFind).fsFilesFind(rt.Connection.(shared.Connection), "/etc", nil)
		require.NoError(t, err)
		require.Equal(t, []string{"/etc/example.conf"}, found)
		require.Equal(t, []bool{cross}, f.cross)
	}
}

// files.find(depth: 0) searches from alone; sharing an ID with the search of
// no depth would answer one with the other's cached list.
func TestFilesFindIDKeepsDepthZero(t *testing.T) {
	unbounded := &mqlFilesFind{From: plugin.TValue[string]{Data: `C:\mqltest`, State: plugin.StateIsSet}}
	depth0 := &mqlFilesFind{
		From:  plugin.TValue[string]{Data: `C:\mqltest`, State: plugin.StateIsSet},
		Depth: plugin.TValue[int64]{Data: 0, State: plugin.StateIsSet},
	}
	depth1 := &mqlFilesFind{
		From:  plugin.TValue[string]{Data: `C:\mqltest`, State: plugin.StateIsSet},
		Depth: plugin.TValue[int64]{Data: 1, State: plugin.StateIsSet},
	}

	ids := map[string]bool{}
	for _, f := range []*mqlFilesFind{unbounded, depth0, depth1} {
		id, err := f.id()
		require.NoError(t, err)
		ids[id] = true
	}
	assert.Len(t, ids, 3)
}

// Measured: /proc/mounts lines of a privileged debian:12 container on Docker
// Desktop 29.10.1, 2026-12-07 (overlay root options shortened). The files
// below them are synthetic stand-ins for what each mount held there.
const localOnlyProcMounts = `overlay / overlay rw,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=666 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
root@localhost:/srv/remote /mnt/remote fuse.sshfs rw,nosuid,nodev,relatime,user_id=0,group_id=0,allow_other 0 0
tmpfs /mnt/scratch tmpfs rw,relatime 0 0
127.0.0.1:/srv/nfsexport /mnt/nfs nfs rw,relatime,vers=3,hard,nolock,proto=tcp,sec=sys,addr=127.0.0.1 0 0
`

func localOnlyFS(t *testing.T) afero.Fs {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/proc/mounts", []byte(localOnlyProcMounts))
	writeMemFSFile(t, mockFS, "/proc/1/status", nil)
	writeMemFSFile(t, mockFS, "/mnt/scratch/tmpfs-suid", nil)
	writeMemFSFile(t, mockFS, "/mnt/nfs/nfs-suid", nil)
	writeMemFSFile(t, mockFS, "/mnt/remote/remote-suid", nil)
	return mockFS
}

func findPaths(t *testing.T, runtime *plugin.Runtime, args map[string]*llx.RawData) ([]string, error) {
	t.Helper()
	res, err := NewResource(runtime, "files.find", args)
	require.NoError(t, err)
	list := res.(*mqlFilesFind).GetList()
	if list.Error != nil {
		return nil, list.Error
	}
	paths := []string{}
	for _, f := range list.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	return paths, nil
}

func TestFilesFindLocalOnly(t *testing.T) {
	linux := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	fsConn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{Platform: linux}, "", nil, localOnlyFS(t))
	require.NoError(t, err)
	// A running system without find: the mount command fails too, so the
	// mount table comes from /proc/mounts and the walk falls back to the
	// native one, with the prunes of the live table.
	live := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: noFindConnection{fsConn},
		Callback:   &providerCallbacks{},
	}

	all, err := findPaths(t, live, map[string]*llx.RawData{"from": llx.StringData("/mnt"), "type": llx.StringData("file"), "xdev": llx.BoolData(true)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/mnt/scratch/tmpfs-suid", "/mnt/nfs/nfs-suid", "/mnt/remote/remote-suid"}, all)

	// localOnly alone crosses into local mounts
	local, err := findPaths(t, live, map[string]*llx.RawData{"from": llx.StringData("/"), "type": llx.StringData("file"), "localOnly": llx.BoolData(true)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/mnt/scratch/tmpfs-suid"}, local)

	// xdev: false keeps the search on the start filesystem
	root, err := findPaths(t, live, map[string]*llx.RawData{"from": llx.StringData("/mnt/scratch"), "localOnly": llx.BoolData(true), "xdev": llx.BoolData(false)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/mnt/scratch", "/mnt/scratch/tmpfs-suid"}, root)

	// a start on a remote filesystem of the live table has no local files
	remote, err := findPaths(t, live, map[string]*llx.RawData{"from": llx.StringData("/mnt/nfs"), "localOnly": llx.BoolData(true)})
	require.NoError(t, err)
	assert.Empty(t, remote)
}

// A filesystem connection reads a scanned disk: its /proc/mounts is a file
// on that disk, which whoever wrote the disk controls. It never leaves
// anything out of a localOnly search, and never empties one.
func TestFilesFindLocalOnlyIgnoresTableOnDisk(t *testing.T) {
	linux := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	disk := memFSRuntimeOn(t, localOnlyFS(t), linux)

	local, err := findPaths(t, disk, map[string]*llx.RawData{"from": llx.StringData("/"), "type": llx.StringData("file"), "localOnly": llx.BoolData(true)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/proc/mounts", "/proc/1/status", "/mnt/scratch/tmpfs-suid", "/mnt/nfs/nfs-suid", "/mnt/remote/remote-suid"}, local)

	nfs, err := findPaths(t, disk, map[string]*llx.RawData{"from": llx.StringData("/mnt/nfs"), "type": llx.StringData("file"), "localOnly": llx.BoolData(true)})
	require.NoError(t, err)
	assert.Equal(t, []string{"/mnt/nfs/nfs-suid"}, nfs)
}

func TestFilesFindLocalOnlyRefusals(t *testing.T) {
	windows := memFSRuntimeOn(t, afero.NewMemMapFs(), &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}})
	_, err := findPaths(t, windows, map[string]*llx.RawData{"from": llx.StringData(`C:\`), "localOnly": llx.BoolData(true)})
	assert.ErrorContains(t, err, "not supported on Windows")

	linux := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	rel := memFSRuntimeOn(t, localOnlyFS(t), linux)
	_, err = findPaths(t, rel, map[string]*llx.RawData{"from": llx.StringData("etc"), "localOnly": llx.BoolData(true)})
	assert.ErrorContains(t, err, "absolute from path")

	// a running system whose mount table cannot be read
	emptyConn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{Platform: linux}, "", nil, afero.NewMemMapFs())
	require.NoError(t, err)
	none := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: noFindConnection{emptyConn},
		Callback:   &providerCallbacks{},
	}
	_, err = findPaths(t, none, map[string]*llx.RawData{"from": llx.StringData("/"), "localOnly": llx.BoolData(true)})
	assert.ErrorContains(t, err, "cannot read the mount table")
}

// localOnly changes the result, so it needs an id of its own; an explicit
// xdev: false is kept.
func TestFilesFindLocalOnlyID(t *testing.T) {
	rt := memFSRuntime(t, afero.NewMemMapFs())
	id := func(args map[string]*llx.RawData) string {
		res, err := NewResource(rt, "files.find", args)
		require.NoError(t, err)
		return res.MqlID()
	}
	plain := id(map[string]*llx.RawData{"from": llx.StringData("/")})
	local := id(map[string]*llx.RawData{"from": llx.StringData("/"), "localOnly": llx.BoolData(true)})
	localXdev := id(map[string]*llx.RawData{"from": llx.StringData("/"), "localOnly": llx.BoolData(true), "xdev": llx.BoolData(false)})
	assert.Equal(t, "/ -xdev", plain)
	assert.Equal(t, "/ localOnly", local)
	assert.Equal(t, "/ -xdev localOnly", localXdev)
}

func TestFindStartRefused(t *testing.T) {
	tests := []struct {
		name   string
		from   string
		stderr string
		want   bool
	}{
		// Measured: AIX 7.3 TL4, non-root user, 2026-12-05
		{"aix start", "/var/spool/cron/crontabs", "find: cannot chdir to </var/spool/cron/crontabs> : Permission denied\n", true},
		// Measured: macOS 27.2, non-root user, 2026-12-05 (find is bfs)
		{"bfs start", "/var/root", "bfs: error: /var/root: Permission denied.\n", true},
		// Measured: Solaris 11.4.86, non-root user, 2026-12-05
		{"solaris subdirectory", "/tmp/ffr-x", "find: cannot read dir /tmp/ffr-x/sub: Permission denied\n", false},
		// Synthetic: GNU findutils message formats; no target showed these.
		{"gnu start", "/root", "find: '/root': Permission denied\n", true},
		{"gnu start, UTF-8 quotes", "/root", "find: ‘/root’: Permission denied\n", true},
		{"gnu subdirectory", "/etc", "find: '/etc/polkit-1/rules.d': Permission denied\n", false},
		{"bsd subdirectory of /", "/", "find: /var/root: Permission denied\n", false},
		{"start missing", "/nope", "find: '/nope': No such file or directory\n", false},
		{"other path named alike", "/etc", "find: '/etcetera': Permission denied\n", false},
		{"no stderr", "/etc", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, findStartRefused(tt.from, tt.stderr))
		})
	}
}

// Measured: AIX 7.1, 7.2 and 7.3, 2026-12-05: files.find without from listed
// the SSH user's home directory as /.profile and /.ssh, files that don't
// exist.
func TestFilesFindNeedsFrom(t *testing.T) {
	rt := newAixRuntime(t, aixPlatform, nil, nil)
	res, err := CreateResource(rt, "files.find", map[string]*llx.RawData{"name": llx.StringData(".profile")})
	require.NoError(t, err)
	list := res.(*mqlFilesFind).GetList()
	require.Error(t, list.Error)
	assert.Contains(t, list.Error.Error(), "set from")
}

// Measured: AIX 7.3 TL4, non-root user, 2026-12-05: the crontab spool is
// drwxrwx--- bin cron and holds six crontabs; find prints nothing and exits 1.
func TestFilesFindStartRefused(t *testing.T) {
	from := "/var/spool/cron/crontabs"
	findCmd := filesfind.BuildFilesFindCmd(from, false, "file", "", 0o777, "", nil, filesfind.FindFlavor{NoMaxDepth: true}, nil)
	list := func(t *testing.T, stdout, stderr string) ([]any, error) {
		rt := newAixRuntime(t, aixPlatform, nil, map[string]*mock.Command{
			findCmd: {Stdout: stdout, Stderr: stderr, ExitStatus: 1},
		})
		res, err := CreateResource(rt, "files.find", map[string]*llx.RawData{"from": llx.StringData(from), "type": llx.StringData("file"), "permissions": llx.IntData(0o777)})
		require.NoError(t, err)
		l := res.(*mqlFilesFind).GetList()
		return l.Data, l.Error
	}
	refused := "find: cannot chdir to </var/spool/cron/crontabs> : Permission denied\n"

	t.Run("v13 behavior", func(t *testing.T) {
		withStructuredErrors(t, false)
		files, err := list(t, "", refused)
		require.NoError(t, err)
		assert.Empty(t, files)
	})
	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		_, err := list(t, "", refused)
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})
	t.Run("structured errors, a subdirectory refused", func(t *testing.T) {
		withStructuredErrors(t, true)
		// Synthetic: a directory below the start that can't be read
		files, err := list(t, from+"/root\n", "find: cannot chdir to <"+from+"/sub> : Permission denied\n")
		require.NoError(t, err)
		assert.Len(t, files, 1)
	})
}

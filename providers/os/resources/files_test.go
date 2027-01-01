// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"go.mondoo.com/mql/providers/os/fsutil"
	"go.mondoo.com/mql/providers/os/mountedfs"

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
	"go.mondoo.com/mql/providers/os/resources/mount"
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
		found, err := res.(*mqlFilesFind).fsFilesFind(rt.Connection.(shared.Connection), "/etc", nil, nil)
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

// Measured: /proc/mounts lines of an Ubuntu 27.04 daily server image
// (20261201) on EC2, 2026-12-10, cut down to one mount of each kind. The tmpfs
// on /dev/shm sits on the devtmpfs on /dev. The files below them are
// synthetic stand-ins for the world-writable files placed there.
const localOnlyNestedProcMounts = `/dev/nvme0n1p1 / ext4 rw,relatime,discard,errors=remount-ro,commit=30 0 0
devtmpfs /dev devtmpfs rw,nosuid,size=909996k,nr_inodes=227499,mode=755,inode64 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64,usrquota 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=600,ptmxmode=000 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
127.0.0.1:/srv/nfs/rw /mnt/nfs3 nfs rw,relatime,vers=3,hard,proto=tcp,sec=sys,addr=127.0.0.1 0 0
`

// A local filesystem mounted on a pruned pseudo one is searched: the tmpfs on
// /dev/shm below the devtmpfs on /dev, whether the search starts above /dev
// or on it.
func TestFilesFindLocalOnlyBelowPseudoMount(t *testing.T) {
	linux := &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}}
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/proc/mounts", []byte(localOnlyNestedProcMounts))
	writeMemFSFile(t, mockFS, "/etc/ww", nil)
	writeMemFSFile(t, mockFS, "/dev/null", nil)
	writeMemFSFile(t, mockFS, "/dev/pts/0", nil)
	writeMemFSFile(t, mockFS, "/dev/shm/ww", nil)
	writeMemFSFile(t, mockFS, "/dev/shm/sub/ww", nil)
	writeMemFSFile(t, mockFS, "/mnt/nfs3/ww", nil)
	fsConn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{Platform: linux}, "", nil, mockFS)
	require.NoError(t, err)
	live := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: noFindConnection{fsConn},
		Callback:   &providerCallbacks{},
	}

	local, err := findPaths(t, live, map[string]*llx.RawData{"from": llx.StringData("/"), "type": llx.StringData("file"), "localOnly": llx.BoolData(true)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/etc/ww", "/dev/shm/ww", "/dev/shm/sub/ww"}, local)

	dev, err := findPaths(t, live, map[string]*llx.RawData{"from": llx.StringData("/dev"), "type": llx.StringData("file"), "localOnly": llx.BoolData(true)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/dev/shm/ww", "/dev/shm/sub/ww"}, dev)

	// xdev: false keeps the search on the filesystem of the start
	one, err := findPaths(t, live, map[string]*llx.RawData{"from": llx.StringData("/dev"), "type": llx.StringData("file"), "localOnly": llx.BoolData(true), "xdev": llx.BoolData(false)})
	require.NoError(t, err)
	assert.Empty(t, one)
}

// Synthetic: the depth left below each extra start; no target showed this.
func TestLocalOnlyRoots(t *testing.T) {
	scope := mount.LocalSearchScope{Starts: []string{"/dev/shm", "/a/b/c/d"}}
	depth := func(d int64) *int64 { return &d }

	roots := localOnlyRoots("/", nil, true, scope)
	assert.Equal(t, []findRoot{{path: "/"}, {path: "/dev/shm"}, {path: "/a/b/c/d"}}, roots)

	roots = localOnlyRoots("/", depth(2), true, scope)
	assert.Equal(t, []findRoot{{path: "/", depth: depth(2)}, {path: "/dev/shm", depth: depth(0)}}, roots)

	roots = localOnlyRoots("/a", depth(4), true, mount.LocalSearchScope{Starts: []string{"/a/b/c/d"}})
	assert.Equal(t, []findRoot{{path: "/a", depth: depth(4)}, {path: "/a/b/c/d", depth: depth(1)}}, roots)

	scope.StartNonLocal = true
	assert.Equal(t, []findRoot{{path: "/dev/shm"}, {path: "/a/b/c/d"}}, localOnlyRoots("/", nil, true, scope))
	assert.Empty(t, localOnlyRoots("/", nil, false, scope))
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

// A scan of a disk or image tests brokenLink, noUser and noGroup itself, with
// the accounts of the image's /etc/passwd and /etc/group.
func TestFilesFindNativeFileTests(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks and numeric owners")
	}
	// Synthetic: a mounted directory owned by the current user, with a
	// dangling link, a link to a file and a link loop.
	dir := t.TempDir()
	p := func(elem ...string) string { return filepath.Join(append([]string{dir}, elem...)...) }
	require.NoError(t, os.MkdirAll(p("etc"), 0o755))
	require.NoError(t, os.MkdirAll(p("data"), 0o755))
	require.NoError(t, os.WriteFile(p("data", "f"), nil, 0o644))
	require.NoError(t, os.Symlink("f", p("data", "ok")))
	require.NoError(t, os.Symlink("missing", p("data", "dangling")))
	require.NoError(t, os.Symlink("loop", p("data", "loop")))
	uid, gid := os.Getuid(), os.Getgid()

	linux := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	find := func(args map[string]*llx.RawData) ([]string, error) {
		rt := memFSRuntimeOn(t, mountedfs.NewMountedFs(dir), linux)
		args["from"] = llx.StringData("/data")
		return findPaths(t, rt, args)
	}
	writeAccounts := func(uid, gid int) {
		require.NoError(t, os.WriteFile(p("etc", "passwd"), fmt.Appendf(nil, "root:x:0:0::/root:/bin/sh\nme:x:%d:%d::/:/bin/sh\n", uid, gid), 0o644))
		require.NoError(t, os.WriteFile(p("etc", "group"), fmt.Appendf(nil, "root:x:0:\nme:x:%d:\n", gid), 0o644))
	}

	broken, err := find(map[string]*llx.RawData{"type": llx.StringData("brokenLink")})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/data/dangling"}, broken)

	// the current user is known: nothing is unowned
	writeAccounts(uid, gid)
	none, err := find(map[string]*llx.RawData{"type": llx.StringData("file"), "noUser": llx.BoolData(true)})
	require.NoError(t, err)
	assert.Empty(t, none)
	none, err = find(map[string]*llx.RawData{"type": llx.StringData("file"), "noGroup": llx.BoolData(true)})
	require.NoError(t, err)
	assert.Empty(t, none)

	// the current user is unknown: its files, and links to them, are unowned
	writeAccounts(uid+4242, gid+4242)
	unowned, err := find(map[string]*llx.RawData{"type": llx.StringData("file"), "noUser": llx.BoolData(true)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/data/f", "/data/ok"}, unowned)
	ungrouped, err := find(map[string]*llx.RawData{"type": llx.StringData("file"), "noGroup": llx.BoolData(true)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/data/f", "/data/ok"}, ungrouped)

	_, err = find(map[string]*llx.RawData{"xattr": llx.BoolData(true)})
	assert.ErrorContains(t, err, "xattr")
}

func TestFilesFindFileTestsID(t *testing.T) {
	rt := memFSRuntime(t, afero.NewMemMapFs())
	res, err := NewResource(rt, "files.find", map[string]*llx.RawData{
		"from": llx.StringData("/"), "noUser": llx.BoolData(true), "noGroup": llx.BoolData(true), "xattr": llx.BoolData(true),
	})
	require.NoError(t, err)
	assert.Equal(t, "/ -xdev noUser noGroup xattr", res.MqlID())
}

func TestSplitFindOutput(t *testing.T) {
	// Measured: GNU find 4.10.0 on Ubuntu 26.04.1, 2026-12-23, in a directory
	// with a file named "new\nline".
	assert.Equal(t, []string{"/opt/dd/a b", "/opt/dd/new\nline", "/opt/dd/z"},
		splitFindOutput("/opt/dd/a b\n/opt/dd/new\nline\n/opt/dd/z\n", "/opt/dd"))
	// Synthetic: a name that ends in a blank, consecutive line breaks, and no
	// result; no target showed these.
	assert.Equal(t, []string{"/d/x\n\ny", "/d/last "}, splitFindOutput("/d/x\n\ny\n/d/last \n", "/d"))
	assert.Empty(t, splitFindOutput("\n", "/d"))
}

func newFilesFind(t *testing.T, platform *inventory.Platform, mounts string, gnuFind bool) *mqlFilesFind {
	t.Helper()
	cmds := map[string]*mock.Command{}
	if gnuFind {
		cmds["find --version"] = &mock.Command{Stdout: "find (GNU findutils) 4.10.0\n"}
	}
	if mounts != "" {
		cmds[procMountsCmd] = &mock.Command{Stdout: mounts}
	}
	cmds[realPathCmd("/srv/g05files")] = &mock.Command{Stdout: "/srv/g05files\n"}
	cmds[realPathCmd("/srv//g05files/")] = &mock.Command{Stdout: "/srv/g05files\n"}
	cmds[realPathCmd("/var/run")] = &mock.Command{Stdout: "/run\n"}
	conn, err := mock.New(0, &inventory.Asset{Platform: platform}, mock.WithData(&mock.TomlData{Commands: cmds}))
	require.NoError(t, err)
	l := &mqlFilesFind{MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}}
	l.From = plugin.TValue[string]{Data: "/srv/g05files", State: plugin.StateIsSet}
	l.Xdev = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	l.Type = plugin.TValue[string]{Data: "file", State: plugin.StateIsSet}
	l.Permissions = plugin.TValue[int64]{Data: 0o002, State: plugin.StateIsSet}
	return l
}

// findCommand is the command of a search of the whole tree below from.
func findCommand(l *mqlFilesFind) string {
	cmd, _ := l.unixFindCommand(l.From.Data, nil, filesfind.FindFlavor{GNU: l.hasGNUFind()}, nil, filesfind.FileTests{})
	return cmd
}

// A SLES 16 search for world-writable files below /srv/g05files, which holds
// a Btrfs subvolume that is not mounted. -xdev would skip that subvolume.
func TestFilesFindPrunesMountsOnBtrfs(t *testing.T) {
	raw, err := os.ReadFile("filesfind/testdata/sles16-proc-mounts.txt")
	require.NoError(t, err)
	mounts := string(raw)
	sles := &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}

	l := newFilesFind(t, sles, mounts, true)
	assert.Equal(t, `find -L '/srv/g05files' \( -path '/srv/g05files' -o -xtype l -prune -o -true \) -type f -perm -2 -print`, findCommand(l))

	// Crossing filesystems was asked for: nothing to prune, no -xdev.
	l = newFilesFind(t, sles, mounts, true)
	l.Xdev.Data = true
	assert.Equal(t, `find -L '/srv/g05files' \( -path '/srv/g05files' -o -xtype l -prune -o -true \) -type f -perm -2 -print`, findCommand(l))

	// Without GNU find, or without a readable mount table, the search keeps -xdev.
	l = newFilesFind(t, sles, mounts, false)
	assert.Contains(t, findCommand(l), `find -H '/srv/g05files' -xdev `)
	l = newFilesFind(t, sles, "", true)
	assert.Equal(t, `find -L '/srv/g05files' -xdev \( -path '/srv/g05files' -o -xtype l -prune -o -true \) -type f -perm -2 -print`, findCommand(l))

	// A link search never descends through a link either, so it prunes too.
	l = newFilesFind(t, sles, mounts, true)
	l.Type.Data = "link"
	assert.Equal(t, `find -L '/srv/g05files' \( -path '/srv/g05files' -o -xtype l -prune -o -true \) -xtype l -perm -2 -print`, findCommand(l))

	// Synthetic: /var/run is a link to /run, which has mounts below it that the
	// mount table lists under /run. Only -xdev keeps the search out of them.
	l = newFilesFind(t, sles, mounts, true)
	l.From.Data = "/var/run"
	assert.Contains(t, findCommand(l), `find -L '/var/run' -xdev `)

	// Synthetic: the command gets the clean path, so the output has to be
	// split on that one and not on the path as it was given.
	l = newFilesFind(t, sles, mounts, true)
	cmd, from := l.unixFindCommand("/srv//g05files/", nil, filesfind.FindFlavor{GNU: true}, nil, filesfind.FileTests{})
	assert.Contains(t, cmd, `find -L '/srv/g05files' \( `)
	assert.Equal(t, "/srv/g05files", from)

	// The mount table is a Linux one, read only on Linux.
	macos := &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}
	l = newFilesFind(t, macos, mounts, true)
	assert.Equal(t, `find -L '/srv/g05files' -xdev \( -path '/srv/g05files' -o -xtype l -prune -o -true \) -type f -perm -2 -print`, findCommand(l))
}

// On XFS, ext4 and every other filesystem without subvolumes the command is
// unchanged.
func TestFilesFindKeepsXdevWithoutSubvolumes(t *testing.T) {
	raw, err := os.ReadFile("filesfind/testdata/sles15-proc-mounts.txt")
	require.NoError(t, err)
	mounts := string(raw)
	l := newFilesFind(t, &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}, mounts, true)
	assert.Equal(t, `find -L '/srv/g05files' -xdev \( -path '/srv/g05files' -o -xtype l -prune -o -true \) -type f -perm -2 -print`, findCommand(l))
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
		// Synthetic: a directory protected by the macOS privacy controls.
		{"macos privacy start", "/Users/u/Library/Mail", "bfs: error: /Users/u/Library/Mail: Operation not permitted.\n", true},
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
	t.Run("structured errors, from with a trailing slash", func(t *testing.T) {
		// Synthetic: find names the cleaned path
		withStructuredErrors(t, true)
		rt := newAixRuntime(t, aixPlatform, nil, map[string]*mock.Command{
			filesfind.BuildFilesFindCmd(from+"/", false, "file", "", 0o777, "", nil, filesfind.FindFlavor{NoMaxDepth: true}, nil): {Stderr: refused, ExitStatus: 1},
		})
		res, err := CreateResource(rt, "files.find", map[string]*llx.RawData{"from": llx.StringData(from + "/"), "type": llx.StringData("file"), "permissions": llx.IntData(0o777)})
		require.NoError(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(res.(*mqlFilesFind).GetList().Error))
	})
	t.Run("structured errors, a subdirectory refused", func(t *testing.T) {
		withStructuredErrors(t, true)
		// Synthetic: a directory below the start that can't be read
		files, err := list(t, from+"/root\n", "find: cannot chdir to <"+from+"/sub> : Permission denied\n")
		require.NoError(t, err)
		assert.Len(t, files, 1)
	})
}

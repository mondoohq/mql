// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"os"
	"path"
	"strings"
	"testing"

	rawsftp "github.com/pkg/sftp"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// ownedFs is an in-memory file system that names an owner for every path (root
// unless said otherwise) and records what was opened for reading.
type ownedFs struct {
	afero.Fs
	owners map[string][2]int64
	opened []string
}

type ownedInfo struct {
	os.FileInfo
	uid, gid int64
}

func (i ownedInfo) Sys() any { return &shared.FileInfo{Uid: i.uid, Gid: i.gid} }

func (o *ownedFs) info(name string, fi os.FileInfo, err error) (os.FileInfo, error) {
	if err != nil {
		return nil, err
	}
	ow := o.owners[path.Clean(name)]
	return ownedInfo{fi, ow[0], ow[1]}, nil
}

func (o *ownedFs) Stat(name string) (os.FileInfo, error) {
	fi, err := o.Fs.Stat(name)
	return o.info(name, fi, err)
}

func (o *ownedFs) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	fi, err := o.Fs.Stat(name)
	fi, err = o.info(name, fi, err)
	return fi, false, err
}

func (o *ownedFs) Open(name string) (afero.File, error) {
	o.opened = append(o.opened, name)
	return o.Fs.Open(name)
}

const accessHome = "/opt/apache-tomcat-9.0.125"

// accessTree is a Tomcat installation of root, with the modes of an ordinary
// install; the files are the archives that identify it.
func accessTree(t *testing.T) *ownedFs {
	t.Helper()
	o := &ownedFs{Fs: installation(t, tomcatFiles(t, accessHome)), owners: map[string][2]int64{}}
	for _, d := range []string{"/", "/opt", accessHome, accessHome + "/bin", accessHome + "/lib"} {
		require.NoError(t, o.Fs.Chmod(d, 0o755))
	}
	for _, f := range []string{accessHome + "/bin/bootstrap.jar", accessHome + "/lib/catalina.jar"} {
		require.NoError(t, o.Fs.Chmod(f, 0o644))
	}
	return o
}

func (o *ownedFs) mode(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	require.NoError(t, o.Fs.Chmod(p, m))
}

func (o *ownedFs) owner(p string, uid, gid int64) { o.owners[p] = [2]int64{uid, gid} }

func (o *ownedFs) scan(procs ...javaProc) []Binary {
	j := newJavaFS(o)
	j.kind = fsMemory
	return hostedJavaServers(j, procs)
}

func accessProc(pid int64, c javaCred) javaProc {
	return javaProc{Pid: pid, Cwd: "/", Args: tomcat9Args, Cred: c}
}

func (o *ownedFs) readArchive() bool {
	for _, p := range o.opened {
		if strings.HasSuffix(p, ".jar") {
			return true
		}
	}
	return false
}

// A process may only lead the scan to what its user could read, whatever the
// scan itself may read.
func TestAProcessIsOnlyFollowedToWhatItsUserCouldRead(t *testing.T) {
	user := javaCred{Uid: 1000, Gid: 1000}
	tests := []struct {
		name   string
		cred   javaCred
		setup  func(t *testing.T, o *ownedFs)
		listed bool
	}{
		{"world-readable files in searchable directories", user, func(t *testing.T, o *ownedFs) {}, true},
		{"a file of root that only root reads", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome+"/lib/catalina.jar", 0o600)
		}, false},
		{"a directory of root that only root searches", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome, 0o700)
		}, false},
		{"a directory that is readable but not searchable on the way", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, "/opt", 0o644)
		}, false},
		{"a group-readable file of a group the user is not in", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome+"/lib/catalina.jar", 0o640)
			o.owner(accessHome+"/lib/catalina.jar", 0, 2000)
		}, false},
		{"a group-readable file of the user's group", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome+"/lib/catalina.jar", 0o640)
			o.owner(accessHome+"/lib/catalina.jar", 0, 1000)
		}, true},
		{"a group-readable file of a supplementary group", javaCred{Uid: 1000, Gid: 1000, Groups: []int64{4, 2000}}, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome+"/lib/catalina.jar", 0o640)
			o.owner(accessHome+"/lib/catalina.jar", 0, 2000)
		}, true},
		{"a file the user owns", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome+"/lib/catalina.jar", 0o400)
			o.owner(accessHome+"/lib/catalina.jar", 1000, 0)
		}, true},
		{"the owner's bits count for the owner, not the world's", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome+"/lib/catalina.jar", 0o044)
			o.owner(accessHome+"/lib/catalina.jar", 1000, 0)
		}, false},
		{"the group's bits count for a member, not the world's", user, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome+"/lib/catalina.jar", 0o604)
			o.owner(accessHome+"/lib/catalina.jar", 0, 1000)
		}, false},
		{"root reads what it likes", javaCred{}, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome, 0o700)
			o.mode(t, accessHome+"/lib/catalina.jar", 0o600)
		}, true},
		{"a user that could not be read", javaCred{Unknown: true}, func(t *testing.T, o *ownedFs) {}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := accessTree(t)
			tt.setup(t, o)
			got := o.scan(accessProc(7, tt.cred))
			if tt.listed {
				require.Len(t, got, 1)
				assert.Equal(t, []int64{7}, got[0].Pids)
				return
			}
			assert.Empty(t, got)
			assert.False(t, o.readArchive(), "no archive is opened for a user that could not read it: %v", o.opened)
		})
	}
}

// What one process read is not handed to another process of a user who could
// not have read it.
func TestWhatOneProcessReadIsNotHandedToAnotherUser(t *testing.T) {
	o := accessTree(t)
	o.mode(t, accessHome, 0o700)
	got := o.scan(accessProc(7, javaCred{Uid: 1000, Gid: 1000}), accessProc(8, javaCred{}), accessProc(9, javaCred{Uid: 1001, Gid: 1001}))
	require.Len(t, got, 1)
	assert.Equal(t, []int64{8}, got[0].Pids)
}

func TestParseJavaCred(t *testing.T) {
	assert.Equal(t, javaCred{Uid: 1000, Gid: 100, Groups: []int64{4, 24}}, parseJavaCred("1000 100 4 24"))
	assert.Equal(t, javaCred{Uid: 0, Gid: 0}, parseJavaCred("0 0 "))
	for _, bad := range []string{"", "1000", "x 1", "1 -2", "1 2 3 y", "-1 2"} {
		assert.True(t, parseJavaCred(bad).Unknown, bad)
	}
	out := strings.Join([]string{
		"\x01pid 1", "\x01cwd /", "\x01uid 1000", "\x01cred 1000 100 4 24", "+java", "\x01end",
		// no cred line; a second one and one after the arguments drop the record
		"\x01pid 2", "\x01cwd /", "\x01uid 0", "+java", "\x01end",
		"\x01pid 3", "\x01cwd /", "\x01uid 7", "\x01cred 7 7", "\x01cred 0 0", "+java", "\x01end",
		"\x01pid 4", "\x01cwd /", "\x01uid 7", "+java", "\x01cred 0 0", "\x01end",
		"",
	}, "\n")
	got := map[int64]javaCred{}
	for _, p := range parseJavaProcs(strings.NewReader(out), []int64{1, 2, 3, 4}) {
		got[p.Pid] = p.Cred
	}
	assert.Equal(t, javaCred{Uid: 1000, Gid: 100, Groups: []int64{4, 24}}, got[1])
	assert.True(t, got[2].Unknown)
	assert.NotContains(t, got, int64(3))
	assert.NotContains(t, got, int64(4))
}

// The owner of a file comes from what each kind of file system puts in the
// information of a stat: the sudo (cat) one and SFTP.
func TestTheOwnerOfAFileComesFromTheStatOfEachKind(t *testing.T) {
	fi, err := afero.NewMemMapFs().Stat("/")
	require.NoError(t, err)
	uid, gid, ok := javaOwner(ownedInfo{fi, 33, 44}, fsCat)
	assert.True(t, ok)
	assert.Equal(t, [2]int64{33, 44}, [2]int64{uid, gid})
	_, _, ok = javaOwner(ownedInfo{fi, -1, -1}, fsCat)
	assert.False(t, ok, "an owner that is not known")
	_, _, ok = javaOwner(fi, fsSFTP)
	assert.False(t, ok, "a stat without owner")
	_, _, ok = javaOwner(fi, fsMemory)
	assert.False(t, ok, "the owner the in-memory file system makes up is no owner")
	uid, gid, ok = javaOwner(sftpInfo{fi}, fsSFTP)
	assert.True(t, ok)
	assert.Equal(t, [2]int64{1000, 100}, [2]int64{uid, gid})
}

type sftpInfo struct{ os.FileInfo }

func (sftpInfo) Sys() any { return &rawsftp.FileStat{UID: 1000, GID: 100} }

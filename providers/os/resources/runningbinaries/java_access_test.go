// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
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
	// links are symbolic links by path, to their target as written; lstat shows
	// them as links and does not follow them
	links  map[string]string
	opened []string
	// blind makes the file system say nothing of owners
	blind bool
}

// linkInfo is how the fake shows a link.
type linkInfo struct{ os.FileInfo }

func (linkInfo) Mode() os.FileMode { return os.ModeSymlink | 0o777 }

type ownedInfo struct {
	os.FileInfo
	uid, gid int64
}

func (i ownedInfo) Sys() any { return &shared.FileInfo{Uid: i.uid, Gid: i.gid} }

func (o *ownedFs) info(name string, fi os.FileInfo, err error) (os.FileInfo, error) {
	if err != nil {
		return nil, err
	}
	if o.blind {
		return fi, nil
	}
	ow := o.owners[path.Clean(name)]
	return ownedInfo{fi, ow[0], ow[1]}, nil
}

func (o *ownedFs) Stat(name string) (os.FileInfo, error) {
	fi, err := o.Fs.Stat(name)
	return o.info(name, fi, err)
}

func (o *ownedFs) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	var fi os.FileInfo
	var err error
	if _, ok := o.links[path.Clean(name)]; ok {
		fi, err = o.Fs.Stat("/")
		if err == nil {
			fi = linkInfo{fi}
		}
	} else {
		fi, err = o.Fs.Stat(name)
	}
	fi, err = o.info(name, fi, err)
	return fi, true, err
}

func (o *ownedFs) ReadlinkIfPossible(name string) (string, error) {
	if l, ok := o.links[path.Clean(name)]; ok {
		return l, nil
	}
	return "", os.ErrInvalid
}

func (o *ownedFs) Open(name string) (afero.File, error) {
	o.opened = append(o.opened, name)
	return o.Fs.Open(name)
}

// rootCred is the superuser, which the tests that are not about access use for
// processes on a file system with owners.
var rootCred = javaCred{Known: true}

const accessHome = "/opt/apache-tomcat-9.0.125"

// accessTree is a Tomcat installation of root, with the modes of an ordinary
// install; the files are the archives that identify it.
func accessTree(t *testing.T) *ownedFs {
	t.Helper()
	o := &ownedFs{Fs: installation(t, tomcatFiles(t, accessHome)), owners: map[string][2]int64{}, links: map[string]string{}}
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
	user := javaCred{Known: true, Uid: 1000, Gid: 1000}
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
		{"a group-readable file of a supplementary group", javaCred{Known: true, Uid: 1000, Gid: 1000, Groups: []int64{4, 2000}}, func(t *testing.T, o *ownedFs) {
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
		{"root reads what it likes", rootCred, func(t *testing.T, o *ownedFs) {
			o.mode(t, accessHome, 0o700)
			o.mode(t, accessHome+"/lib/catalina.jar", 0o600)
		}, true},
		{"a user that could not be read", javaCred{}, func(t *testing.T, o *ownedFs) {}, false},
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
	got := o.scan(accessProc(7, javaCred{Known: true, Uid: 1000, Gid: 1000}), accessProc(8, rootCred), accessProc(9, javaCred{Known: true, Uid: 1001, Gid: 1001}))
	require.Len(t, got, 1)
	assert.Equal(t, []int64{8}, got[0].Pids)
}

func TestParseJavaCred(t *testing.T) {
	assert.Equal(t, javaCred{Known: true, Uid: 1000, Gid: 100, Groups: []int64{4, 24}}, parseJavaCred("1000\t1000\t1000\t1000|100 100 100 100|4 24"))
	assert.Equal(t, javaCred{Known: true}, parseJavaCred("0 0 0 0|0 0 0 0| "))
	// a process that is changing who it is has no user: real, effective, saved
	// and file system ids must be the same, for the user and for the group
	for _, bad := range []string{"", "1000", "1000 0 0 0|1 1 1 1|", "1000 1000 1000 0|1 1 1 1|", "0 0 0 0|1 1 1 0|", "0 0 0 0|1 1 1|",
		"0 0 0 0|1 1 1 1|x", "x x x x|1 1 1 1|", "-1 -1 -1 -1|1 1 1 1|", "0 0 0 0|1 1 1 1|-4"} {
		assert.False(t, parseJavaCred(bad).Known, bad)
	}
	out := strings.Join([]string{
		"\x01pid 1", "\x01cred 1000 1000 1000 1000|100 100 100 100|4 24", "\x01cwd /", "\x01uid 1000", "+java", "\x01end",
		// no cred line; a second one and one after the arguments drop the record
		"\x01pid 2", "\x01cwd /", "\x01uid 0", "+java", "\x01end",
		"\x01pid 3", "\x01cred 7 7 7 7|7 7 7 7|", "\x01cwd /", "\x01uid 7", "\x01cred 0 0 0 0|0 0 0 0|", "+java", "\x01end",
		"\x01pid 4", "\x01cred 7 7 7 7|7 7 7 7|", "\x01cwd /", "\x01uid 7", "+java", "\x01cred 0 0 0 0|0 0 0 0|", "\x01end",
		"",
	}, "\n")
	got := map[int64]javaCred{}
	for _, p := range parseJavaProcs(strings.NewReader(out), []int64{1, 2, 3, 4}) {
		got[p.Pid] = p.Cred
	}
	assert.Equal(t, javaCred{Known: true, Uid: 1000, Gid: 100, Groups: []int64{4, 24}}, got[1])
	assert.False(t, got[2].Known)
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

func (o *ownedFs) may(c javaCred, p string) bool {
	j := newJavaFS(o)
	j.kind = fsMemory
	j.as(c)
	return j.mayUse(p, 4)
}

// A path is judged by what it leads to, one component at a time.
func TestALinkIsFollowedOneComponentAtATime(t *testing.T) {
	user := javaCred{Known: true, Uid: 1000, Gid: 1000}
	t.Run("a relative target", func(t *testing.T) {
		o := accessTree(t)
		o.links["/opt/current"] = "apache-tomcat-9.0.125"
		assert.True(t, o.may(user, "/opt/current/lib/catalina.jar"))
		o.mode(t, accessHome, 0o700)
		assert.False(t, o.may(user, "/opt/current/lib/catalina.jar"), "the directory it leads to is checked, not the link")
	})
	t.Run("an absolute target", func(t *testing.T) {
		o := accessTree(t)
		o.links["/srv/current"] = accessHome
		assert.False(t, o.may(user, "/srv/current/lib/catalina.jar"), "/srv is not there")
		require.NoError(t, o.Fs.MkdirAll("/srv", 0o755))
		assert.True(t, o.may(user, "/srv/current/lib/catalina.jar"))
	})
	t.Run("dot-dot after a link is the parent of what the link leads to", func(t *testing.T) {
		o := accessTree(t)
		o.links["/opt/l"] = accessHome + "/lib"
		assert.True(t, o.may(user, "/opt/l/../bin/bootstrap.jar"), "the parent of lib is the home, not /opt")
		assert.False(t, o.may(user, "/opt/l/../../bin/bootstrap.jar"))
	})
	t.Run("dot-dot needs the directory it leaves to be searchable", func(t *testing.T) {
		o := accessTree(t)
		assert.True(t, o.may(user, accessHome+"/bin/../lib/catalina.jar"))
		o.mode(t, accessHome+"/bin", 0o600)
		assert.False(t, o.may(user, accessHome+"/bin/../lib/catalina.jar"))
	})
	t.Run("a loop", func(t *testing.T) {
		o := accessTree(t)
		o.links["/opt/a"], o.links["/opt/b"] = "b", "a"
		assert.False(t, o.may(user, "/opt/a/lib/catalina.jar"))
	})
	t.Run("at most 40 links", func(t *testing.T) {
		for _, n := range []struct {
			links int
			ok    bool
		}{{40, true}, {41, false}} {
			o := accessTree(t)
			for i := 0; i < n.links; i++ {
				next := "/opt/l" + strconv.Itoa(i+1)
				if i == n.links-1 {
					next = accessHome
				}
				o.links["/opt/l"+strconv.Itoa(i)] = next
			}
			assert.Equal(t, n.ok, o.may(user, "/opt/l0/lib/catalina.jar"), "%d links", n.links)
		}
	})
}

// What one user was refused is asked again for the next process: a process that
// is not reported leaves the files it read on record as unreadable, which holds
// for the next one only when it was not refused something that the next may read.
func TestWhatOneUserWasRefusedIsAskedAgainForTheNext(t *testing.T) {
	o := accessTree(t)
	require.NoError(t, afero.WriteFile(o.Fs, accessHome+"/conf/VERSION.txt", []byte("1.2.3\n"), 0o644))
	require.NoError(t, afero.WriteFile(o.Fs, accessHome+"/conf/secret.txt", []byte("x"), 0o640))
	o.owner(accessHome+"/conf/secret.txt", 0, 2000)
	o.mode(t, accessHome+"/conf", 0o755)
	catalina := accessHome + "/lib/catalina.jar"
	j := newJavaFS(o)
	j.kind = fsMemory

	// a process whose user reads the version and the archive, and is refused
	// the third file, and is not reported
	j.as(javaCred{Known: true, Uid: 1000, Gid: 1000})
	_, ok := j.readFile(accessHome + "/conf/VERSION.txt")
	require.True(t, ok)
	require.NotEmpty(t, j.jarEntries(catalina, "META-INF/MANIFEST.MF"))
	_, ok = j.readFile(accessHome + "/conf/secret.txt")
	require.False(t, ok)
	j.release(false)

	j.as(javaCred{Known: true, Uid: 1001, Gid: 1001, Groups: []int64{2000}})
	b, ok := j.readFile(accessHome + "/conf/VERSION.txt")
	assert.True(t, ok)
	assert.Equal(t, "1.2.3\n", string(b))
	assert.NotEmpty(t, j.jarEntries(catalina, "META-INF/MANIFEST.MF"))
	_, ok = j.readFile(accessHome + "/conf/secret.txt")
	assert.True(t, ok)
}

// The parts of a record that a user controls cannot make a credential.
func TestLinesThatLookLikeFramesAreNoCredential(t *testing.T) {
	lines := func(l ...string) string { return strings.Join(append(l, ""), "\n") }
	parse := func(out string, pids ...int64) map[int64]javaProc {
		res := map[int64]javaProc{}
		for _, p := range parseJavaProcs(strings.NewReader(out), pids) {
			res[p.Pid] = p
		}
		return res
	}
	user := "\x01cred 1000 1000 1000 1000|1000 1000 1000 1000|"
	t.Run("a working directory that carries a record of the next pid", func(t *testing.T) {
		got := parse(lines(
			"\x01pid 10", user, "\x01cwd /srv", "\x01end", // the user's own text, a line at a time
			"\x01pid 20", "\x01cred 0 0 0 0|0 0 0 0|", "\x01cwd /", "\x01uid 0", "+java", "+-jar", "+forged.jar", "\x01end",
			"\x01uid 1000", "+java", "\x01end",
			// the real record of pid 20, which the script prints in any case
			"\x01pid 20", "\x01cred 1001 1001 1001 1001|1001 1001 1001 1001|", "\x01cwd /", "\x01uid 1001", "+java", "\x01end",
		), 10, 20)
		assert.NotContains(t, got, int64(20), "a pid with two records has none")
		assert.Equal(t, javaCred{Known: true, Uid: 1000, Gid: 1000}, got[10].Cred)
	})
	t.Run("a second credential", func(t *testing.T) {
		got := parse(lines(
			"\x01pid 10", user, "\x01cwd /srv", "\x01cred 0 0 0 0|0 0 0 0|", "\x01uid 0", "+java", "\x01end",
			"\x01pid 11", user, "\x01cwd /srv", "\x01uid 5", "\x01cred 0 0 0 0|0 0 0 0|", "+java", "\x01end",
		), 10, 11)
		assert.Empty(t, got)
	})
	t.Run("a credential that does not come first", func(t *testing.T) {
		got := parse(lines("\x01pid 12", "\x01cwd /srv", "\x01cred 0 0 0 0|0 0 0 0|", "\x01uid 0", "+java", "\x01end"), 12)
		assert.Empty(t, got)
	})
	t.Run("a pid record out of turn", func(t *testing.T) {
		got := parse(lines(
			"\x01pid 10", user, "\x01cwd /srv", "\x01uid 5", "+java", "\x01pid 30", "\x01cred 0 0 0 0|0 0 0 0|", "+java", "\x01end",
			"\x01pid 30", user, "\x01cwd /srv", "\x01uid 5", "+java", "\x01end",
		), 10, 30)
		assert.Empty(t, got, "a record that was open when another began, and the pid that began it")
	})
	t.Run("a forged record for a pid whose own record never comes", func(t *testing.T) {
		got := parse(lines(
			"\x01pid 10", user, "\x01cwd /srv", "\x01uid 5", "+java", "\x01end",
		), 10, 40)
		assert.NotContains(t, got, int64(40))
	})
	t.Run("a line that is too long costs its record and no other", func(t *testing.T) {
		long := strings.Repeat("x", maxJavaLine+1)
		out := lines(
			"\x01pid 10", user, "\x01cwd /srv", "\x01uid 5", "+java", "\x01end",
			"\x01pid 11", user, "\x01cwd /srv", "\x01uid 5", "+java", "+"+long, "\x01end",
			"\x01pid 12", user, "\x01cwd /srv", "\x01uid 5", "+java", "\x01end",
		)
		procs, over := parseJavaProcsCounted(strings.NewReader(out), []int64{10, 11, 12})
		assert.Equal(t, 1, over)
		var pids []int64
		for _, p := range procs {
			pids = append(pids, p.Pid)
			assert.True(t, p.Cred.Known, "the user of %d", p.Pid)
		}
		assert.Equal(t, []int64{10, 12}, pids)
	})
	t.Run("output that ends inside a record loses that record", func(t *testing.T) {
		got := parse(strings.Join([]string{
			"\x01pid 10", user, "\x01cwd /srv", "\x01uid 5", "+java", "\x01end",
			"\x01pid 11", user, "\x01cwd /srv",
		}, "\n"), 10, 11)
		require.Contains(t, got, int64(10))
		assert.True(t, got[10].Cred.Known)
		assert.NotContains(t, got, int64(11))
	})
	t.Run("the arguments of a process over 1 MiB cost its record", func(t *testing.T) {
		arg := func(n int) string { return "+" + strings.Repeat("x", n-1) } // n bytes of command line with its separator
		ok, over := arg(maxJavaArgs), arg(maxJavaArgs+1)
		out := lines(
			"\x01pid 10", user, "\x01cwd /srv", "\x01uid 5", ok, "+", "\x01end",
			"\x01pid 11", user, "\x01cwd /srv", "\x01uid 5", over, "+", "\x01end",
			"\x01pid 12", user, "\x01cwd /srv", "\x01uid 5", "+java", "\x01end",
		)
		procs, n := parseJavaProcsCounted(strings.NewReader(out), []int64{10, 11, 12})
		assert.Equal(t, 1, n)
		var pids []int64
		for _, p := range procs {
			pids = append(pids, p.Pid)
		}
		assert.Equal(t, []int64{10, 12}, pids)
	})
	t.Run("an executable that comes after the working directory", func(t *testing.T) {
		got := parse(lines("\x01pid 12", user, "\x01cwd /srv", "\x01exe /usr/bin/java", "\x01uid 0", "+java", "\x01end"), 12)
		assert.Empty(t, got)
	})
}

// Nothing is allowed to a process whose user is not known, nor on a file system
// that does not say who owns what, and both are counted for the warning.
func TestWhatIsNotKnownIsRefusedAndCounted(t *testing.T) {
	jar := accessHome + "/lib/catalina.jar"
	t.Run("the zero credential is no user", func(t *testing.T) {
		o := accessTree(t)
		assert.Empty(t, o.scan(javaProc{Pid: 1, Cwd: "/", Args: tomcat9Args}))
		j := newJavaFS(o)
		j.kind = fsMemory
		assert.False(t, j.mayUse(jar, 4), "a scan that was given no process")
	})
	t.Run("a user that is not known", func(t *testing.T) {
		o := accessTree(t)
		j := newJavaFS(o)
		j.kind = fsMemory
		got := hostedJavaServers(j, []javaProc{accessProc(1, javaCred{})})
		assert.Empty(t, got)
		assert.Equal(t, 1, j.unknownUsers)
	})
	t.Run("an owner that is not known", func(t *testing.T) {
		o := accessTree(t)
		o.blind = true
		j := newJavaFS(o)
		j.kind = fsSFTP
		j.as(javaCred{Known: true, Uid: 1000, Gid: 1000})
		assert.False(t, j.mayUse(jar, 4))
		assert.Positive(t, j.unknownOwners)
		assert.True(t, j.acc.denied)
		j.as(rootCred)
		assert.True(t, j.mayUse(jar, 4), "the superuser is not restricted")
	})
}

// The script, run against a made-up /proc, prints the whole identity of a
// process and a link target only when it is one line.
func TestTheScriptPrintsTheWholeIdentityAndOneLineLinks(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no shell")
	}
	root := t.TempDir()
	proc := func(pid, status, exe, cwd string) {
		d := filepath.Join(root, pid)
		require.NoError(t, os.MkdirAll(d, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(d, "cmdline"), []byte("java\x00-jar\x00app.jar\x00"), 0o644))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "t", exe), 0o755))
		require.NoError(t, os.Symlink(filepath.Join(root, "t", exe), filepath.Join(d, "exe")))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "t", cwd), 0o755))
		require.NoError(t, os.Symlink(filepath.Join(root, "t", cwd), filepath.Join(d, "cwd")))
	}
	status := func(uid, gid string) string {
		return "Name:\tjava\nUid:\t" + uid + "\nGid:\t" + gid + "\nFDSize:\t64\nGroups:\t4 24 \n"
	}
	proc("1", status("1000\t1000\t1000\t1000", "100\t100\t100\t100"), "jvm", "work")
	proc("2", status("1000\t0\t0\t0", "100\t100\t100\t100"), "jvm", "work")
	proc("3", status("1000\t1000\t1000\t1000", "100\t100\t100\t100"), "jvm", "inner\nline")
	proc("4", status("1000\t1000\t1000\t1000", "100\t100\t100\t100"), "jvm\n", "work")
	script := strings.Replace(javaProcScript([]int64{1, 2, 3, 4}), "d=/proc/$p", "d="+root+"/$p", 1)
	out, err := exec.Command("sh", "-c", script).Output()
	require.NoError(t, err)
	got := map[int64]javaProc{}
	for _, p := range parseJavaProcs(strings.NewReader(string(out)), []int64{1, 2, 3, 4}) {
		got[p.Pid] = p
	}
	require.Len(t, got, 4)
	assert.Equal(t, javaCred{Known: true, Uid: 1000, Gid: 100, Groups: []int64{4, 24}}, got[1].Cred)
	assert.Equal(t, filepath.Join(root, "t", "jvm"), got[1].Exe)
	assert.Equal(t, filepath.Join(root, "t", "work"), got[1].Cwd)
	assert.False(t, got[2].Cred.Known, "the ids of the process are not all the same")
	assert.Empty(t, got[3].Cwd, "a newline inside the name")
	if runtime.GOOS == "linux" {
		// the readlink of other systems does not end a target that ends in a newline
		assert.Empty(t, got[4].Exe, "a newline at the end of the name")
	}
	assert.Equal(t, []string{"java", "-jar", "app.jar"}, got[1].Args)
}

// A refusal counts for the process whether it was found now or was already
// known, so that what the process read is not left on record for another user.
func TestARefusalFromTheCacheIsStillARefusal(t *testing.T) {
	o := accessTree(t)
	require.NoError(t, afero.WriteFile(o.Fs, accessHome+"/conf/VERSION.txt", []byte("1.2.3\n"), 0o644))
	require.NoError(t, afero.WriteFile(o.Fs, accessHome+"/conf/secret.txt", []byte("x"), 0o640))
	o.owner(accessHome+"/conf/secret.txt", 0, 2000)
	o.mode(t, accessHome+"/conf", 0o755)
	j := newJavaFS(o)
	j.kind = fsMemory
	for i := 1; i <= 2; i++ {
		j.as(javaCred{Known: true, Uid: 1000, Gid: 1000})
		_, ok := j.readFile(accessHome + "/conf/VERSION.txt")
		assert.True(t, ok)
		_, ok = j.readFile(accessHome + "/conf/secret.txt")
		assert.False(t, ok)
		assert.True(t, j.acc.denied, "process %d of the user", i)
		j.release(false)
	}
	j.as(javaCred{Known: true, Uid: 1001, Gid: 1001, Groups: []int64{2000}})
	_, ok := j.readFile(accessHome + "/conf/VERSION.txt")
	assert.True(t, ok)
	_, ok = j.readFile(accessHome + "/conf/secret.txt")
	assert.True(t, ok)
}

func TestEveryProcessWithoutAKnownUserIsCounted(t *testing.T) {
	o := accessTree(t)
	j := newJavaFS(o)
	j.kind = fsMemory
	procs := []javaProc{accessProc(1, javaCred{}), accessProc(2, javaCred{}), {Pid: 3, Args: []string{"java"}}}
	assert.Empty(t, hostedJavaServers(j, procs))
	assert.Equal(t, 2, j.unknownUsers, "the third has too few arguments to be looked at, and is not counted again")
}

// An SFTP server that sends no owners shows every file as root's. A bit that the
// real owner might not share must not be granted through the class that happens
// to match the user.
func TestAnSFTPFileOfRootNeedsTheBitInEveryClass(t *testing.T) {
	user := javaCred{Known: true, Uid: 1000, Gid: 1000}
	jar := accessHome + "/lib/catalina.jar"
	for _, tt := range []struct {
		mode os.FileMode
		kind fsKind
		ok   bool
	}{
		{0o644, fsSFTP, true},
		{0o604, fsSFTP, false},
		{0o640, fsSFTP, false},
		{0o604, fsCat, true},
	} {
		o := accessTree(t)
		o.mode(t, jar, tt.mode)
		j := newJavaFS(o)
		j.kind = tt.kind
		j.as(user)
		assert.Equal(t, tt.ok, j.mayUse(jar, 4), "%v on %v", tt.mode, tt.kind)
	}
}

// The reader takes lines as bufio.ScanLines does, up to its limit.
func TestTheLineReaderTakesLinesLikeTheScanner(t *testing.T) {
	read := func(s string) (lines []string, over int) {
		br := bufio.NewReaderSize(strings.NewReader(s), 64<<10)
		var buf []byte
		for {
			b, o, err := readJavaLine(br, buf)
			if err != nil {
				return
			}
			if o {
				over++
			} else {
				lines = append(lines, string(b))
			}
			buf = b[:0]
		}
	}
	scan := func(s string) (lines []string) {
		sc := bufio.NewScanner(strings.NewReader(s))
		sc.Buffer(nil, maxJavaLine)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		return
	}
	for _, s := range []string{"", "a", "a\n", "a\nb", "\n\n", "a\r\nb\r\n", "x\r", "\r\n"} {
		l, o := read(s)
		assert.Equal(t, scan(s), l, "%q", s)
		assert.Zero(t, o)
	}
	var sb strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&sb, "+%s\n+arg %d\n", strings.Repeat("c", 100000+i), i)
	}
	l, _ := read(sb.String())
	assert.Equal(t, scan(sb.String()), l, "lines over the size of the buffer")
	// the limit counts the newline
	l, o := read(strings.Repeat("a", maxJavaLine-1) + "\nb\n")
	assert.Equal(t, 0, o)
	assert.Len(t, l, 2)
	l, o = read(strings.Repeat("a", maxJavaLine) + "\nb\n")
	assert.Equal(t, 1, o)
	assert.Equal(t, []string{"b"}, l)
}

// Three ordinary processes through the real script, against a made-up /proc with
// the layout of a kernel's status: names with spaces and non-ASCII characters,
// and a process name that looks like a status line.
func TestOrdinaryProcessesThroughTheScript(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no shell")
	}
	root := t.TempDir()
	mk := func(pid, status, exe, cwd string, args []string) {
		d := filepath.Join(root, pid)
		require.NoError(t, os.MkdirAll(d, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644))
		ex := filepath.Join(root, "t", exe)
		require.NoError(t, os.MkdirAll(filepath.Dir(ex), 0o755))
		require.NoError(t, os.WriteFile(ex, []byte("x"), 0o755))
		require.NoError(t, os.Symlink(ex, filepath.Join(d, "exe")))
		cw := filepath.Join(root, "t", cwd)
		require.NoError(t, os.MkdirAll(cw, 0o755))
		require.NoError(t, os.Symlink(cw, filepath.Join(d, "cwd")))
	}
	st := func(name, uid, gid, groups string) string {
		return "Name:\t" + name + "\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t1\nNgid:\t0\nPid:\t1\nPPid:\t1\nTracerPid:\t0\n" +
			"Uid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n" +
			"Gid:\t" + gid + "\t" + gid + "\t" + gid + "\t" + gid + "\n" +
			"FDSize:\t256\nGroups:\t" + groups + "\nNStgid:\t1\nVmPeak:\t 1 kB\n"
	}
	tomcat := []string{"/usr/bin/java", "-Dcatalina.home=/opt/tomcat", "org.apache.catalina.startup.Bootstrap", "start"}
	spaced := []string{"java", "-Dcatalina.home=../tomcat dir ü", "-cp", "lib/a b.jar:lib/ç.jar", "org.apache.catalina.startup.Bootstrap", "start"}
	mk("101", st("java", "0", "0", ""), "usr/lib/jvm/java-17/bin/java", "", tomcat)
	mk("202", st("java", "997", "995", "995 44 1001 "), "usr/lib/jvm/java-21/bin/java", "opt/es",
		[]string{"/usr/share/elasticsearch/jdk/bin/java", "-Xms1g", "org.elasticsearch.bootstrap.Elasticsearch"})
	mk("303", st("my app|Uid:", "1000", "1000", "4 24 27 "), "opt/jdk ü/bin/java", "home/u/Mein Ordner ✓", spaced)
	pids := []int64{101, 202, 303}
	script := strings.Replace(javaProcScript(pids), "d=/proc/$p", "d="+root+"/$p", 1)
	out, err := exec.Command("sh", "-c", script).Output()
	require.NoError(t, err)
	got := map[int64]javaProc{}
	for _, p := range parseJavaProcs(bytes.NewReader(out), pids) {
		got[p.Pid] = p
	}
	require.Len(t, got, 3)
	assert.Equal(t, javaCred{Known: true}, got[101].Cred)
	assert.Equal(t, javaCred{Known: true, Uid: 997, Gid: 995, Groups: []int64{995, 44, 1001}}, got[202].Cred)
	assert.Equal(t, int64(997), got[202].Uid)
	assert.Equal(t, javaCred{Known: true, Uid: 1000, Gid: 1000, Groups: []int64{4, 24, 27}}, got[303].Cred)
	assert.Equal(t, filepath.Join(root, "t", "opt/jdk ü/bin/java"), got[303].Exe)
	assert.Equal(t, filepath.Join(root, "t", "home/u/Mein Ordner ✓"), got[303].Cwd)
	assert.Equal(t, filepath.Join(root, "t", "opt/es"), got[202].Cwd)
	assert.Equal(t, filepath.Join(root, "t"), got[101].Cwd)
	assert.Equal(t, spaced, got[303].Args)
	assert.Equal(t, tomcat, got[101].Args)
}

// What is read of a refused process is charged each time it is read again.
func TestARefusedProcessIsChargedForWhatItReadsAgain(t *testing.T) {
	o := accessTree(t)
	require.NoError(t, afero.WriteFile(o.Fs, accessHome+"/conf/secret.txt", []byte("x"), 0o600))
	o.mode(t, accessHome+"/conf", 0o755)
	jar := accessHome + "/lib/catalina.jar"
	j := newJavaFS(o)
	j.kind = fsMemory
	var step int64
	for i := 1; i <= 4; i++ {
		before := j.left
		j.as(javaCred{Known: true, Uid: 1000, Gid: 1000})
		require.NotEmpty(t, j.jarEntries(jar, "META-INF/MANIFEST.MF"))
		_, ok := j.readFile(accessHome + "/conf/secret.txt")
		require.False(t, ok)
		j.release(false)
		if i == 1 {
			step = before - j.left
			require.Positive(t, step)
		}
		assert.Equal(t, step, before-j.left, "read %d", i)
	}
}

// The listed executable of a process decides, and one with a set-id bit is not
// examined.
func TestAListedExecutableWithASetIDBitIsNotExamined(t *testing.T) {
	jvm := "/usr/lib/jvm/bin/java"
	fs := installation(t, tomcatFiles(t, "/opt/apache-tomcat-9.0.125"))
	require.NoError(t, afero.WriteFile(fs, jvm, []byte("x"), 0o755))
	out := "\x01pid 4519\n\x01cred 0 0 0 0|0 0 0 0|\n\x01exe " + jvm + "\n\x01cwd /\n+" + strings.Join(tomcat9Args, "\n+") + "\n+\n\x01end\n"
	list := []Binary{{Path: jvm, Pids: []int64{4519}}}
	assert.Len(t, javaServerBinaries(&fakeConnection{fs: fs, output: out}, list), 1)
	for _, m := range []os.FileMode{os.ModeSetuid | 0o755, os.ModeSetgid | 0o755} {
		require.NoError(t, fs.Chmod(jvm, m))
		assert.Empty(t, javaServerBinaries(&fakeConnection{fs: fs, output: out}, list), "%v", m)
	}
}

// What is complete before the cap on the output is examined.
func TestWhatIsCompleteBeforeTheCapOnTheOutputIsExamined(t *testing.T) {
	jvm := "/usr/lib/jvm/bin/java"
	fs := installation(t, tomcatFiles(t, "/opt/apache-tomcat-9.0.125"))
	rec := func(pid string) string {
		return "\x01pid " + pid + "\n\x01cred 0 0 0 0|0 0 0 0|\n\x01exe " + jvm + "\n\x01cwd /\n+" + strings.Join(tomcat9Args, "\n+") + "\n+\n\x01end\n"
	}
	out := rec("1") + rec("2")
	old := maxJavaOutput
	maxJavaOutput = int64(len(rec("1"))) + 20
	defer func() { maxJavaOutput = old }()
	got := javaServerBinaries(&fakeConnection{fs: fs, output: out}, []Binary{{Path: jvm, Pids: []int64{1, 2}}})
	require.Len(t, got, 1)
	assert.Equal(t, []int64{1}, got[0].Pids)
}

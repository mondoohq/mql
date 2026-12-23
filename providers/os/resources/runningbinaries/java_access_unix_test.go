// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package runningbinaries

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// On the scanner's own disk the check reads the real owners and modes, follows
// links, and judges by the class the kernel would pick: a user that is in the
// file's group gets the group's bits even where the world's bits are wider.
func TestOnTheLocalDiskAProcessIsFollowedToWhatItsUserCouldRead(t *testing.T) {
	root := filepath.Join(t.TempDir(), "srv")
	home := filepath.Join(root, "apache-tomcat-9.0.125")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "lib"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "bin", "bootstrap.jar"), manifestJar(t, tomcatBootstrapManifest), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(home, "lib", "catalina.jar"), manifestJar(t, tomcatCatalinaManifest), 0o644))
	linkDir := t.TempDir()
	// the directories of this test are made searchable for everybody (the
	// temporary ones are private); the ones above are the test machine's
	for _, d := range []string{root, filepath.Dir(root), filepath.Dir(filepath.Dir(root)), linkDir} {
		require.NoError(t, os.Chmod(d, 0o755))
	}
	link := filepath.Join(linkDir, "current")
	require.NoError(t, os.Symlink(home, link))

	uid, gid := int64(os.Getuid()), int64(os.Getgid())
	// a user other than the owner, in the owner's group, and one in neither
	inGroup := javaCred{Known: true, Uid: uid + 1, Gid: gid}
	stranger := javaCred{Known: true, Uid: uid + 1, Gid: gid + 1}
	scan := func(c javaCred, named string) []Binary {
		return hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{{Pid: 1, Cred: c, Cwd: "/", Args: slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", named)}})
	}
	if len(scan(inGroup, home)) != 1 {
		t.Skip("the temporary directory cannot be searched by another user of the same group")
	}
	assert.Len(t, scan(stranger, home), 1)
	assert.Len(t, scan(javaCred{Known: true, Uid: uid, Gid: gid}, home), 1)

	// 0705: the owner and the world may search it, the group may not
	require.NoError(t, os.Chmod(home, 0o705))
	assert.Empty(t, scan(inGroup, home), "the group's bits count for a member of the group")
	assert.Len(t, scan(stranger, home), 1)
	assert.Empty(t, scan(inGroup, link), "a link to it is no way around")
	require.NoError(t, os.Chmod(home, 0o755))
	assert.Len(t, scan(inGroup, link), 1, "a link to a directory the user may search is followed")

	// a file the group may not read, in a directory it may
	require.NoError(t, os.Chmod(filepath.Join(home, "lib", "catalina.jar"), 0o604))
	assert.Empty(t, scan(inGroup, home))
	assert.Len(t, scan(stranger, home), 1)
	require.NoError(t, os.Chmod(filepath.Join(home, "lib", "catalina.jar"), 0o644))

	// a link above the installation that leads into a directory the user may
	// not search
	require.NoError(t, os.Chmod(root, 0o705))
	assert.Empty(t, scan(inGroup, link), "the directories a link leads through are checked, not only the link")
	assert.Len(t, scan(stranger, link), 1)
}

// The script, run against a made-up /proc, prints the whole identity of a
// process and a link target only when it is one line.
func TestTheScriptPrintsTheWholeIdentityAndOneLineLinks(t *testing.T) {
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

// Three ordinary processes through the real script, against a made-up /proc with
// the layout of a kernel's status: names with spaces and non-ASCII characters,
// and a process name that looks like a status line.
func TestOrdinaryProcessesThroughTheScript(t *testing.T) {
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
	mk("303", st("my app|Uid:", "1000", "1000", "4 24 27 "), "opt/jdk ü/bin/java", "home/u/mein büro ✓", spaced)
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
	assert.Equal(t, filepath.Join(root, "t", "home/u/mein büro ✓"), got[303].Cwd)
	assert.Equal(t, filepath.Join(root, "t", "opt/es"), got[202].Cwd)
	assert.Equal(t, filepath.Join(root, "t"), got[101].Cwd)
	assert.Equal(t, spaced, got[303].Args)
	assert.Equal(t, tomcat, got[101].Args)
}

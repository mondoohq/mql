// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package runningbinaries

import (
	"archive/zip"
	"bytes"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/afero"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/connection/ssh/sftp"
)

// shell runs a command on this machine, as the connection of a sudo scan does
// on the asset.
type shell struct{}

func (shell) RunCommand(command string) (*shared.Command, error) {
	cmd := exec.Command("sh", "-c", command)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	status := 0
	if ee, ok := err.(*exec.ExitError); ok {
		status = ee.ExitCode()
	} else if err != nil {
		return nil, err
	}
	return &shared.Command{Command: command, Stdout: &stdout, Stderr: &stderr, ExitStatus: status}, nil
}

func TestCatFileSystemReadsAtMostTheLimit(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.jar")
	require.NoError(t, os.WriteFile(big, bytes.Repeat([]byte{'a'}, 5000), 0o644))
	small := filepath.Join(dir, "small.jar")
	require.NoError(t, os.WriteFile(small, []byte("small"), 0o644))
	fifo := filepath.Join(dir, "fifo.jar")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))

	old := maxPlainFile
	maxPlainFile = 100
	defer func() { maxPlainFile = old }()

	j := newJavaFS(cat.New(shell{}))

	j.as(rootCred)
	require.Equal(t, fsCat, j.kind)
	got := within(t, func() fileResult { b, ok := j.readFile(small); return fileResult{b, ok} })
	assert.True(t, got.ok)
	assert.Equal(t, "small", string(got.data))
	assert.Equal(t, sha([]byte("small")), j.digests[small], "the bytes that were read are the bytes that are hashed")

	// a file over the limit is not read whole: head stops at limit+1
	r := within(t, func() fileResult { b, ok := newJavaFS(cat.New(shell{})).readFile(big); return fileResult{b, ok} })
	assert.False(t, r.ok)
	for _, p := range []string{fifo, "/dev/zero", filepath.Join(dir, "missing")} {
		r := within(t, func() fileResult { b, ok := newJavaFS(cat.New(shell{})).readFile(p); return fileResult{b, ok} })
		assert.False(t, r.ok, p)
	}
}

// bigGraylogJar is a server archive with enough entries that its directory is
// most of the file, which the tests treat as over the limit of an ordinary
// archive.
func bigGraylogJar(t *testing.T, version string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, content string) {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = io.WriteString(w, content)
		require.NoError(t, err)
	}
	add("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: org.graylog2.bootstrap.Main\n")
	for i := range 4000 {
		add("org/graylog2/C"+strconv.Itoa(i)+".class", "class")
	}
	add("version.properties", "project.version="+version+"\n")
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// smallArchives makes every archive of the test a large one.
func smallArchives(t *testing.T, n int64) {
	old := maxJarSize
	maxJarSize = n
	t.Cleanup(func() { maxJarSize = old })
}

func graylogOn(t *testing.T, dir string, jars ...[]byte) (afero.Fs, []javaProc) {
	var procs []javaProc
	for i, jar := range jars {
		home := filepath.Join(dir, "graylog-"+strconv.Itoa(i))
		require.NoError(t, os.MkdirAll(home, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(home, "graylog.jar"), jar, 0o644))
		procs = append(procs, javaProc{Cred: rootCred, Pid: int64(i + 1), Cwd: home, Args: slicesReplace(graylogArgs, "/opt/graylog-7.2.3", home)})
	}
	return afero.NewOsFs(), procs
}

func TestALargeArchiveIsReadAtOffsetsOnTheLocalDisk(t *testing.T) {
	jar := bigGraylogJar(t, "7.2.3")
	smallArchives(t, int64(len(jar))-1)
	fs, procs := graylogOn(t, t.TempDir(), jar)

	got := hostedJavaServers(newJavaFS(fs), procs)
	require.Len(t, got, 1)
	assert.Equal(t, "graylog", got[0].Hosted.Name)
	assert.Equal(t, "7.2.3", got[0].Hosted.Version)
	assert.Equal(t, sha(jar), got[0].Digest, "the digest of the whole file, from the same handle")
}

func TestALargeArchiveNeedsAHandleThatReadsAtAnOffset(t *testing.T) {
	jar := bigGraylogJar(t, "7.2.3")
	smallArchives(t, int64(len(jar))-1)

	// the in-memory handle does not, whatever the file system is called
	mem := installation(t, map[string]any{"/opt/graylog-7.2.3/graylog.jar": jar})
	assert.Empty(t, hostedJavaServers(jfs(mem), []javaProc{{Cred: rootCred, Pid: 1, Cwd: "/", Args: graylogArgs}}))
	assert.True(t, offsetHandle(&sftp.File{}))
	f, err := os.Open(filepath.Join(t.TempDir()))
	require.NoError(t, err)
	defer f.Close()
	assert.True(t, offsetHandle(f))
	mf, err := mem.Open("/opt/graylog-7.2.3/graylog.jar")
	require.NoError(t, err)
	assert.False(t, offsetHandle(mf))

	// the file systems that read whole files get no large archive: not asked for it
	assert.False(t, newJavaFS(cat.New(nil)).offsetKind())
	assert.False(t, jfs(mem).offsetKind())
	assert.True(t, newJavaFS(afero.NewOsFs()).offsetKind())
	assert.True(t, newJavaFS(&sftp.Fs{}).offsetKind())
}

func TestOneLargeArchivePerScan(t *testing.T) {
	jar := bigGraylogJar(t, "7.2.3")
	smallArchives(t, int64(len(jar))-1)
	fs, procs := graylogOn(t, t.TempDir(), jar, bigGraylogJar(t, "7.2.2"))

	got := hostedJavaServers(newJavaFS(fs), procs)
	require.Len(t, got, 1, "the second large archive is not opened")
	assert.Equal(t, "7.2.3", got[0].Hosted.Version)
}

func TestALargeArchiveOverTheLimitIsNotOpened(t *testing.T) {
	jar := bigGraylogJar(t, "7.2.3")
	smallArchives(t, int64(len(jar))-1)
	old := maxLargeJarSize
	maxLargeJarSize = int64(len(jar)) - 1
	defer func() { maxLargeJarSize = old }()
	fs, procs := graylogOn(t, t.TempDir(), jar)
	assert.Empty(t, hostedJavaServers(newJavaFS(fs), procs))
}

func TestALargeArchiveWithALyingDirectoryIsRefused(t *testing.T) {
	// the directory of the archive is bigger than the limit of a large one
	jar := bigGraylogJar(t, "7.2.3")
	smallArchives(t, int64(len(jar))-1)
	old := largeZip
	largeZip = zipLimits{dir: 1 << 10, entries: 256 << 10, slack: 4 << 20}
	defer func() { largeZip = old }()
	fs, procs := graylogOn(t, t.TempDir(), jar)
	assert.Empty(t, hostedJavaServers(newJavaFS(fs), procs))
}

func TestASymlinkToAFileThatIsNoArchiveIsNoJar(t *testing.T) {
	// the same through a symlink to a file that is not an archive
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(secret, []byte("root only"), 0o600))
	lib := filepath.Join(dir, "opensearch-2.19.9/lib")
	require.NoError(t, os.MkdirAll(lib, 0o755))
	require.NoError(t, os.Symlink(secret, filepath.Join(lib, "opensearch-2.19.9.jar")))
	args := slicesReplace(opensearchArgs, "/opt/opensearch-2.19.9", filepath.Join(dir, "opensearch-2.19.9"))
	_, _, ok := matchJavaServer(newJavaFS(afero.NewOsFs()), javaProc{Cred: rootCred, Cwd: "/", Args: args})
	assert.False(t, ok)
}

func graylogJarOf(version string, t *testing.T, size int) []byte {
	return archiveOf(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: org.graylog2.bootstrap.Main\n",
		"version.properties":   "project.version=" + version + "\n",
	}, 200, size)
}

// onDisk writes the files of an installation to the local disk under dir.
func onDisk(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for p, b := range files {
		full := filepath.Join(dir, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, b, 0o644))
	}
}

func graylogProc(pid, uid int64, home string) javaProc {
	return javaProc{Cred: rootCred, Pid: pid, Uid: uid, Cwd: home, Args: slicesReplace(graylogArgs, "/opt/graylog-7.2.3", home)}
}

func TestAnOpenSearchOf18MBAndAGraylogAreBothReported(t *testing.T) {
	// opensearch-3.10.1.jar (18,234,907 bytes, 9,228 entries) was over the former
	// limit of 16 MiB: it is an ordinary archive, and must not take the slot of
	// the one large archive of the scan, which is Graylog's
	osJar := archiveOf(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nX-Compile-OpenSearch-Version: 3.10.1\nX-Compile-Lucene-Version: 10.6.0\nImplementation-Title: org.opensearch#server;3.10.1\nImplementation-Version: 3.10.1\n"}, 9228, 18_234_907)
	require.Greater(t, len(osJar), 17<<20)
	glJar := graylogJarOf("7.2.3", t, 22<<20)
	smallArchives(t, 20<<20) // the large ones of a test are smaller than Graylog's

	dir := t.TempDir()
	onDisk(t, dir, map[string][]byte{
		"opensearch-3.10.1/lib/opensearch-3.10.1.jar": osJar,
		"graylog/graylog.jar":                         glJar,
	})
	osHome := filepath.Join(dir, "opensearch-3.10.1")
	procs := []javaProc{
		{Cred: rootCred, Pid: 1, Cwd: osHome, Args: slicesReplace(opensearchArgs, "/opt/opensearch-2.19.9", osHome)},
		graylogProc(2, 0, filepath.Join(dir, "graylog")),
	}
	got := hostedJavaServers(newJavaFS(afero.NewOsFs()), procs)
	require.Len(t, got, 2)
	assert.Equal(t, "opensearch", got[0].Hosted.Name)
	assert.Equal(t, "3.10.1", got[0].Hosted.Version)
	assert.Equal(t, sha(osJar), got[0].Digest)
	assert.Equal(t, "graylog", got[1].Hosted.Name)
	assert.Equal(t, "7.2.3", got[1].Hosted.Version)
	assert.Equal(t, sha(glJar), got[1].Digest)
}

func TestAJunkLargeArchiveDoesNotHideTheRealOne(t *testing.T) {
	smallArchives(t, 1<<20)
	dir := t.TempDir()
	real := graylogJarOf("7.2.3", t, 2<<20)
	// a jar that is large and valid but is not Graylog's: no Main-Class
	junk := archiveOf(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "version.properties": "project.version=0.0.1\n"}, 200, 2<<20)
	// a file that is large and no archive at all
	notZip := make([]byte, 2<<20)
	onDisk(t, dir, map[string][]byte{"real/graylog.jar": real, "junk1/graylog.jar": junk, "junk2/graylog.jar": notZip, "junk3/graylog.jar": junk})
	proc := func(pid int64, name string) javaProc { return graylogProc(pid, 1000, filepath.Join(dir, name)) }

	t.Run("one junk and then the real one", func(t *testing.T) {
		got := hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{proc(1, "junk1"), proc(2, "real")})
		require.Len(t, got, 1)
		assert.Equal(t, filepath.Join(dir, "real/graylog.jar"), got[0].Path)
		assert.Equal(t, sha(real), got[0].Digest)
	})
	t.Run("junk that is refused or not proven costs no attempt", func(t *testing.T) {
		// a file that is no archive, a valid archive that is not Graylog's and
		// another one: none of them gets as far as the sequential read
		j := newJavaFS(afero.NewOsFs())
		j.as(rootCred)
		got := hostedJavaServers(j, []javaProc{proc(1, "junk2"), proc(2, "junk1"), proc(3, "junk3"), proc(4, "real")})
		require.Len(t, got, 1)
		assert.Equal(t, sha(real), got[0].Digest)
		assert.Zero(t, j.largeFailed)
		assert.Equal(t, maxLargeJarSize-int64(len(real)), j.largeLeft, "only the real archive was read to the end")
	})
	t.Run("one real archive takes the slot", func(t *testing.T) {
		onDisk(t, dir, map[string][]byte{"real2/graylog.jar": graylogJarOf("7.2.2", t, 2<<20)})
		got := hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{proc(1, "real"), proc(2, "real2")})
		require.Len(t, got, 1)
		assert.Equal(t, "7.2.3", got[0].Hosted.Version)
	})
}

// rewritingScan returns a javaFS on the local disk that calls rewrite between
// the read of the entries of a large archive and the read of the whole file.
func rewritingScan(rewrite func()) *javaFS {
	j := newJavaFS(afero.NewOsFs())
	j.as(rootCred)
	j.afterEntries = rewrite
	return j
}

func TestALargeArchiveThatIsRewrittenWhileItIsReadIsDropped(t *testing.T) {
	smallArchives(t, 1<<20)
	jar := graylogJarOf("7.2.3", t, 2<<20)
	setup := func(t *testing.T) (string, javaProc) {
		dir := t.TempDir()
		onDisk(t, dir, map[string][]byte{"graylog/graylog.jar": jar})
		return filepath.Join(dir, "graylog/graylog.jar"), graylogProc(1, 0, filepath.Join(dir, "graylog"))
	}
	patch := func(t *testing.T, file string, at int64, b []byte) {
		f, err := os.OpenFile(file, os.O_WRONLY, 0)
		require.NoError(t, err)
		defer f.Close()
		_, err = f.WriteAt(b, at)
		require.NoError(t, err)
	}

	t.Run("the bytes of the version entry change", func(t *testing.T) {
		file, proc := setup(t)
		at := int64(bytes.Index(jar, []byte("project.version=7.2.3")))
		require.Positive(t, at)
		got := hostedJavaServers(rewritingScan(func() { patch(t, file, at+int64(len("project.version=")), []byte("9.9.9")) }), []javaProc{proc})
		assert.Empty(t, got, "the digest and the version would be of different bytes")
	})
	t.Run("the central directory changes", func(t *testing.T) {
		file, proc := setup(t)
		at := int64(bytes.LastIndex(jar, []byte("PK\x01\x02")))
		require.Positive(t, at)
		got := hostedJavaServers(rewritingScan(func() { patch(t, file, at+int64(len("PK\x01\x02"))+4, []byte{0x7f}) }), []javaProc{proc})
		assert.Empty(t, got)
	})
	t.Run("a region that was not read changes: the digest is of the new bytes", func(t *testing.T) {
		file, proc := setup(t)
		at := int64(len(jar) / 2) // inside the padding
		got := hostedJavaServers(rewritingScan(func() { patch(t, file, at, []byte("changed")) }), []javaProc{proc})
		require.Len(t, got, 1)
		now, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, sha(now), got[0].Digest)
		assert.Equal(t, "7.2.3", got[0].Hosted.Version)
	})
	t.Run("the file is truncated", func(t *testing.T) {
		file, proc := setup(t)
		j := rewritingScan(func() { require.NoError(t, os.Truncate(file, int64(len(jar))-1000)) })
		got := hostedJavaServers(j, []javaProc{proc})
		assert.Empty(t, got)
		assert.Equal(t, maxLargeJarSize, j.largeLeft, "what was read of an archive that was dropped is given back")
	})
	t.Run("the time of the scan runs out during the read", func(t *testing.T) {
		_, proc := setup(t)
		var j *javaFS
		j = rewritingScan(func() { j.deadline = time.Now().Add(-time.Second) })
		assert.Empty(t, hostedJavaServers(j, []javaProc{proc}))
	})
	t.Run("nothing changes", func(t *testing.T) {
		_, proc := setup(t)
		got := hostedJavaServers(rewritingScan(func() {}), []javaProc{proc})
		require.Len(t, got, 1)
		assert.Equal(t, sha(jar), got[0].Digest)
	})
}

func TestAnArchiveOverTheOrdinaryLimitReadsNoMoreThanItsNamesThroughAHandleThatIsNotAFile(t *testing.T) {
	// the sftp kind on an in-memory file system: the handle is not an *os.File
	// nor an *sftp.File, so the archive is not read at offsets, whatever the
	// file system is called
	smallArchives(t, 1<<20)
	jar := graylogJarOf("7.2.3", t, 2<<20)
	fs := installation(t, map[string]any{"/opt/graylog-7.2.3/graylog.jar": jar})
	j := newJavaFS(fs)
	j.as(rootCred)
	j.kind = fsSFTP
	assert.Empty(t, hostedJavaServers(j, []javaProc{{Cred: rootCred, Pid: 1, Cwd: "/", Args: graylogArgs}}))
}

func TestALargeArchiveIsReadForTheNamesOfItsFirstCallOnly(t *testing.T) {
	smallArchives(t, 1<<20)
	dir := t.TempDir()
	jar := graylogJarOf("7.2.3", t, 2<<20)
	onDisk(t, dir, map[string][]byte{"graylog.jar": jar})
	j := newJavaFS(afero.NewOsFs())
	j.as(rootCred)
	p := filepath.Join(dir, "graylog.jar")
	got := j.jarEntries(p, "META-INF/MANIFEST.MF", "version.properties")
	require.Len(t, got, 2)
	// the archive was verified for these entries: nothing else is read from it
	assert.Empty(t, j.jarEntries(p, "org/example/internal/package0/ClassNumber0.class"))
	assert.Empty(t, j.jarEntries(p, "pad.bin"))
}

// recordingShell is shell that keeps the commands.
type recordingShell struct {
	shell
	commands []string
}

func (r *recordingShell) RunCommand(command string) (*shared.Command, error) {
	r.commands = append(r.commands, command)
	return r.shell.RunCommand(command)
}

func TestUnderSudoAnOrdinaryArchiveIsReadThroughOneBoundedCommandAndALargeOneIsNotAsked(t *testing.T) {
	smallArchives(t, 20<<20)
	osJar := archiveOf(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nX-Compile-OpenSearch-Version: 3.10.1\nImplementation-Version: 3.10.1\n"}, 9228, 18_234_907)
	glJar := graylogJarOf("7.2.3", t, 22<<20)
	dir := t.TempDir()
	onDisk(t, dir, map[string][]byte{"opensearch-3.10.1/lib/opensearch-3.10.1.jar": osJar, "graylog/graylog.jar": glJar})
	osHome := filepath.Join(dir, "opensearch-3.10.1")
	runner := &recordingShell{}
	j := newJavaFS(cat.New(runner))
	j.as(rootCred)
	require.Equal(t, fsCat, j.kind)

	got := hostedJavaServers(j, []javaProc{
		{Cred: rootCred, Pid: 1, Cwd: osHome, Args: slicesReplace(opensearchArgs, "/opt/opensearch-2.19.9", osHome)},
		graylogProc(2, 0, filepath.Join(dir, "graylog")),
	})
	require.Len(t, got, 1, "the large archive is not recognised under sudo")
	assert.Equal(t, "opensearch", got[0].Hosted.Name)
	assert.Equal(t, sha(osJar), got[0].Digest)
	// every read of an archive is bounded by the ordinary limit, never by the
	// one of the large path (1 GiB)
	bound := "head -c " + strconv.FormatInt(maxJarSize+1, 10)
	reads := 0
	for _, c := range runner.commands {
		if strings.Contains(c, "head -c") {
			reads++
			assert.Contains(t, c, "head -c", c)
			assert.NotContains(t, c, strconv.FormatInt(maxLargeJarSize+1, 10))
			if strings.Contains(c, "graylog.jar") || strings.Contains(c, "opensearch-3.10.1.jar") {
				assert.Contains(t, c, bound, c)
			}
		}
	}
	assert.Positive(t, reads)
}

// sparseWriter writes a file whose all-zero chunks are holes, so that an
// archive of a gigabyte costs nothing on disk.
type sparseWriter struct {
	f   *os.File
	pos int64
}

func (w *sparseWriter) Write(p []byte) (int, error) {
	if len(p) >= 4096 && !slices.ContainsFunc(p, func(b byte) bool { return b != 0 }) {
		_, err := w.f.Seek(int64(len(p)), io.SeekCurrent)
		w.pos += int64(len(p))
		return len(p), err
	}
	n, err := w.f.Write(p)
	w.pos += int64(n)
	return n, err
}

// sparseJar writes a valid archive with the given text entries and a stored
// entry of pad zero bytes, as a sparse file.
func sparseJar(t *testing.T, path string, texts map[string]string, pad int64) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()
	sw := &sparseWriter{f: f}
	zw := zip.NewWriter(sw)
	for name, text := range texts {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = io.WriteString(w, text)
		require.NoError(t, err)
	}
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "pad.bin", Method: zip.Store})
	require.NoError(t, err)
	chunk := make([]byte, 1<<20)
	for left := pad; left > 0; left -= int64(len(chunk)) {
		_, err = w.Write(chunk[:min(int64(len(chunk)), left)])
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Truncate(sw.pos))
}

func graylogTexts(version string) map[string]string {
	return map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: org.graylog2.bootstrap.Main\n",
		"version.properties":   "project.version=" + version + "\n",
	}
}

func TestAJunkLargeArchiveNearTheLimitDoesNotUseUpWhatTheRealOneNeeds(t *testing.T) {
	// the limit of what a scan reads of large archives is 200 MiB here (1 GiB in
	// production): a valid archive of 150 MiB with another main class is read to
	// the end for its digest, then the real Graylog of 60 MiB
	smallArchives(t, 1<<20)
	oldLarge := maxLargeJarSize
	maxLargeJarSize = 200 << 20
	defer func() { maxLargeJarSize = oldLarge }()
	dir := t.TempDir()
	sparseJar(t, filepath.Join(dir, "junk/graylog.jar"), map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: com.example.Other\n",
		"version.properties":   "project.version=0.0.1\n",
	}, 150<<20)
	sparseJar(t, filepath.Join(dir, "real/graylog.jar"), graylogTexts("7.2.3"), 60<<20)

	got := hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{
		graylogProc(1, 1000, filepath.Join(dir, "junk")),
		graylogProc(2, 1000, filepath.Join(dir, "real")),
	})
	require.Len(t, got, 1, "the sequential read of the junk archive is given back")
	assert.Equal(t, filepath.Join(dir, "real/graylog.jar"), got[0].Path)
	assert.Equal(t, "7.2.3", got[0].Hosted.Version)
}

func TestASecondRealLargeArchiveIsSaidOnceAsALimit(t *testing.T) {
	smallArchives(t, 1<<20)
	buf := logged(t)
	dir := t.TempDir()
	onDisk(t, dir, map[string][]byte{
		"a/graylog.jar": graylogJarOf("7.2.3", t, 2<<20),
		"b/graylog.jar": graylogJarOf("7.2.2", t, 2<<20),
	})
	j := newJavaFS(afero.NewOsFs())
	j.as(rootCred)
	got := hostedJavaServers(j, []javaProc{
		graylogProc(1, 0, filepath.Join(dir, "a")),
		graylogProc(2, 0, filepath.Join(dir, "b")),
	})
	require.Len(t, got, 1)
	assert.Empty(t, j.limit, "it is no limit that ends the reading")
	assert.Equal(t, 1, strings.Count(buf.String(), "running binaries:"), "one warning: %s", buf.String())
	assert.Contains(t, buf.String(), `"limit":"large-archives"`)
	assert.Contains(t, buf.String(), `"archives":1`)
}

func TestTheDirectoryOfALargeArchiveIsChargedToTheBudget(t *testing.T) {
	smallArchives(t, 1<<20)
	dir := t.TempDir()
	jar := graylogJarOf("7.2.3", t, 2<<20)
	onDisk(t, dir, map[string][]byte{"graylog/graylog.jar": jar})
	j := newJavaFS(afero.NewOsFs())
	j.as(rootCred)
	got := hostedJavaServers(j, []javaProc{graylogProc(1, 0, filepath.Join(dir, "graylog"))})
	require.Len(t, got, 1)
	_, regions := boundedZipRecorded(bytes.NewReader(jar), int64(len(jar)), largeZip)
	require.NotNil(t, regions)
	assert.Greater(t, regions.dirBytes(), int64(10<<10), "the directory of 200 entries and the end of the file")
	assert.GreaterOrEqual(t, maxJavaBytes-j.left, regions.dirBytes())

	t.Run("an archive that is refused is charged what was read of it", func(t *testing.T) {
		old := largeZip
		largeZip = zipLimits{dir: 1 << 10, entries: 256 << 10, slack: 4 << 20}
		defer func() { largeZip = old }()
		j := newJavaFS(afero.NewOsFs())
		j.as(rootCred)
		assert.Empty(t, hostedJavaServers(j, []javaProc{graylogProc(1, 0, filepath.Join(dir, "graylog"))}))
		assert.Positive(t, maxJavaBytes-j.left, "the end of the file was read before the directory was refused")
	})
}

func TestSparseJunkFromOrdinaryUsersDoesNotHideTheRealGraylog(t *testing.T) {
	// two files of 150 MiB that are no archives (holes), from ordinary users, and
	// then the real Graylog of another ordinary user
	smallArchives(t, 1<<20)
	oldLarge := maxLargeJarSize
	maxLargeJarSize = 200 << 20
	defer func() { maxLargeJarSize = oldLarge }()
	dir := t.TempDir()
	for _, n := range []string{"junk1", "junk2"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, n), 0o755))
		f, err := os.Create(filepath.Join(dir, n, "graylog.jar"))
		require.NoError(t, err)
		require.NoError(t, f.Truncate(150<<20))
		require.NoError(t, f.Close())
	}
	sparseJar(t, filepath.Join(dir, "real/graylog.jar"), graylogTexts("7.2.3"), 60<<20)
	got := hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{
		graylogProc(1, 1000, filepath.Join(dir, "junk1")),
		graylogProc(2, 1001, filepath.Join(dir, "junk2")),
		graylogProc(3, 1002, filepath.Join(dir, "real")),
	})
	require.Len(t, got, 1)
	assert.Equal(t, "7.2.3", got[0].Hosted.Version)
}

func TestOnlyAnArchiveThatFailedTheSequentialReadCountsAsAFailure(t *testing.T) {
	smallArchives(t, 1<<20)
	dir := t.TempDir()
	onDisk(t, dir, map[string][]byte{
		"a/graylog.jar": graylogJarOf("7.2.3", t, 2<<20),
		"b/graylog.jar": graylogJarOf("7.2.2", t, 2<<20),
		"c/graylog.jar": graylogJarOf("7.2.1", t, 2<<20),
	})
	// the files are shortened while they are read: every proof is followed by a
	// sequential read that fails
	j := rewritingScan(func() {})
	var truncate []string
	for _, n := range []string{"a", "b", "c"} {
		truncate = append(truncate, filepath.Join(dir, n, "graylog.jar"))
	}
	calls := 0
	j.afterEntries = func() {
		require.NoError(t, os.Truncate(truncate[calls], 2<<20-1000))
		calls++
	}
	buf := logged(t)
	got := hostedJavaServers(j, []javaProc{
		graylogProc(1, 0, filepath.Join(dir, "a")),
		graylogProc(2, 0, filepath.Join(dir, "b")),
		graylogProc(3, 0, filepath.Join(dir, "c")),
	})
	assert.Empty(t, got)
	assert.Equal(t, 2, calls, "two failed attempts are the limit of a scan, the third is not opened")
	assert.Equal(t, 2, j.largeFailed)
	assert.Equal(t, maxLargeJarSize, j.largeLeft, "what was read of them is given back")
	assert.Contains(t, buf.String(), `"limit":"large-archives"`)
}

func TestTheWarningOfAScanNamesTheLimitThatSkippedJVMsAndCountsTheLargeArchives(t *testing.T) {
	smallArchives(t, 1<<20)
	old := maxHostedInstallations
	maxHostedInstallations = 1
	defer func() { maxHostedInstallations = old }()
	buf := logged(t)
	dir := t.TempDir()
	onDisk(t, dir, map[string][]byte{
		"a/graylog.jar": graylogJarOf("7.2.3", t, 2<<20),
		"b/graylog.jar": graylogJarOf("7.2.2", t, 2<<20),
	})
	home := filepath.Join(dir, "t/apache-tomcat-9.0.125")
	for p, c := range tomcatFiles(t, home) {
		var b []byte
		switch v := c.(type) {
		case string:
			b = []byte(v)
		case []byte:
			b = v
		}
		onDisk(t, "/", map[string][]byte{p: b})
	}
	procs := []javaProc{graylogProc(1, 0, filepath.Join(dir, "a")), graylogProc(2, 0, filepath.Join(dir, "b"))}
	procs = append(procs, javaProc{Cred: rootCred, Pid: 3, Uid: 0, Cwd: home, Args: slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", home)})
	got := hostedJavaServers(newJavaFS(afero.NewOsFs()), procs)
	require.Len(t, got, 1)
	assert.Contains(t, buf.String(), `"limit":"installations"`, "the limit that skipped the JVM, not large-archives")
	assert.Contains(t, buf.String(), `"archives":1`)
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	es, err := os.ReadDir("/dev/fd")
	require.NoError(t, err)
	return len(es)
}

func TestNoScanLeavesALargeArchiveOpen(t *testing.T) {
	smallArchives(t, 1<<20)
	dir := t.TempDir()
	junk := archiveOf(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "version.properties": "project.version=0.0.1\n"}, 200, 2<<20)
	onDisk(t, dir, map[string][]byte{
		"real/graylog.jar":   graylogJarOf("7.2.3", t, 2<<20),
		"real2/graylog.jar":  graylogJarOf("7.2.2", t, 2<<20),
		"junk/graylog.jar":   junk,
		"notzip/graylog.jar": make([]byte, 2<<20),
	})
	proc := func(pid int64, name string) javaProc { return graylogProc(pid, 0, filepath.Join(dir, name)) }
	for _, tc := range []struct {
		name  string
		procs []javaProc
		hook  func(j *javaFS)
		want  int
	}{
		{"proven and reported", []javaProc{proc(1, "real")}, nil, 1},
		{"valid but not Graylog's", []javaProc{proc(1, "junk")}, nil, 0},
		{"no archive", []javaProc{proc(1, "notzip")}, nil, 0},
		{"proven, then the read fails", []javaProc{proc(1, "real2")}, func(j *javaFS) {
			j.afterEntries = func() { require.NoError(t, os.Truncate(filepath.Join(dir, "real2/graylog.jar"), 2<<20-1000)) }
		}, 0},
		{"a second large archive in the scan", []javaProc{proc(1, "real"), proc(2, "real2")}, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, os.Truncate(filepath.Join(dir, "real2/graylog.jar"), 0))
			onDisk(t, dir, map[string][]byte{"real2/graylog.jar": graylogJarOf("7.2.2", t, 2<<20)})
			before := openDescriptors(t)
			j := newJavaFS(afero.NewOsFs())
			j.as(rootCred)
			if tc.hook != nil {
				tc.hook(j)
			}
			got := hostedJavaServers(j, tc.procs)
			assert.Len(t, got, tc.want)
			assert.Equal(t, before, openDescriptors(t), "every archive that was opened is closed")
		})
	}
}

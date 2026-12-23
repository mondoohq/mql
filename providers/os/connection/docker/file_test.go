// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

// fakeContainer answers the listing commands the way a container's shell
// does for /usr/lib/systemd/journald.conf.d on ubuntu:24.04, which holds one
// regular file, a symlink and a subdirectory.
type fakeContainer struct{}

func (c *fakeContainer) RunCommand(command string) (*shared.Command, error) {
	res := &shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	switch {
	case strings.HasPrefix(command, "ls -1A /usr/lib/systemd/journald.conf.d"):
		res.Stdout.(*bytes.Buffer).WriteString(".hidden.conf\nsyslog.conf\nlinked.conf\nsub\n")
	// /run is a tmpfs: the archive API does not see /run/nginx.pid, the
	// container's shell does.
	case command == "uname -s":
		res.Stdout.(*bytes.Buffer).WriteString("Linux\n")
	case command == "command -v base64":
		res.ExitStatus = 1
	case strings.Contains(command, "test -L") && strings.HasSuffix(command, "/run/nginx.pid"):
		res.Stdout.(*bytes.Buffer).WriteString("0.3.81a4.0.0.1700000000.1700000000.2049.?\n")
	case command == "cat /run/nginx.pid":
		res.Stdout.(*bytes.Buffer).WriteString("71\n")
	case command == "readlink /proc/71/fd/6":
		res.Stdout.(*bytes.Buffer).WriteString("socket:[20845]\n")
	default:
		res.ExitStatus = 1
		res.Stderr.(*bytes.Buffer).WriteString("ls: cannot access: No such file or directory\n")
	}
	return res, nil
}

// Readdirnames lists every entry, not only subdirectories. It used to run
// `find -maxdepth 1 -type d`, so every Glob and directory listing over the
// docker-container transport lost its regular files: journald drop-ins,
// polkit actions, python packages.
func TestReaddirnamesListsEveryEntry(t *testing.T) {
	runner := &fakeContainer{}
	f := &File{path: "/usr/lib/systemd/journald.conf.d", catFs: cat.New(runner)}

	names, err := f.Readdirnames(-1)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{".hidden.conf", "syslog.conf", "linked.conf", "sub"}, names)
}

func TestReaddirnamesOfAMissingDirectoryIsAnError(t *testing.T) {
	f := &File{path: "/nope", catFs: cat.New(&fakeContainer{})}
	_, err := f.Readdirnames(-1)
	assert.Error(t, err, "a failed listing is not an empty directory")
}

// fakeArchive answers the Docker archive API: a stat of a path, and a copy of
// it as a tar stream.
type fakeArchive struct {
	// err, when set, is what the daemon answers to every request
	err   error
	stats map[string]container.PathStat
	files map[string]string
	// uids are the owners the archive's tar headers name, 0 when missing
	uids   map[string]int
	copies []string
}

func (a *fakeArchive) ContainerStatPath(_ context.Context, _ string, options client.ContainerStatPathOptions) (client.ContainerStatPathResult, error) {
	if a.err != nil {
		return client.ContainerStatPathResult{}, a.err
	}
	stat, ok := a.stats[options.Path]
	if !ok {
		return client.ContainerStatPathResult{}, fmt.Errorf("Could not find the file %s in container: %w", options.Path, cerrdefs.ErrNotFound)
	}
	return client.ContainerStatPathResult{Stat: stat}, nil
}

func (a *fakeArchive) CopyFromContainer(_ context.Context, _ string, options client.CopyFromContainerOptions) (client.CopyFromContainerResult, error) {
	a.copies = append(a.copies, options.SourcePath)
	stat, ok := a.stats[options.SourcePath]
	if !ok {
		return client.CopyFromContainerResult{}, fmt.Errorf("Could not find the file %s in container: %w", options.SourcePath, cerrdefs.ErrNotFound)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	// a directory is archived with everything below it
	for path, content := range a.files {
		if path == options.SourcePath || strings.HasPrefix(path, options.SourcePath+"/") {
			_ = tw.WriteHeader(&tar.Header{Name: path, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg, Uid: a.uids[path], Gid: a.uids[path]})
			_, _ = tw.Write([]byte(content))
		}
	}
	_ = tw.Close()
	return client.CopyFromContainerResult{Content: io.NopCloser(&buf), Stat: stat}, nil
}

func etcArchive() *fakeArchive {
	return &fakeArchive{
		stats: map[string]container.PathStat{
			"/etc":                        {Name: "etc", Mode: os.ModeDir | 0o755},
			"/etc/hostname":               {Name: "hostname", Size: 13, Mode: 0o644},
			"/etc/adduser.conf":           {Name: "adduser.conf", Size: 12, Mode: 0o644},
			"/etc/localtime":              {Name: "localtime", Mode: os.ModeSymlink | 0o777, LinkTarget: "/usr/share/zoneinfo/Etc/UTC"},
			"/usr/share/zoneinfo/Etc/UTC": {Name: "UTC", Size: 4, Mode: 0o644},
		},
		files: map[string]string{
			"/etc/hostname":               "c52f9e841644\n",
			"/etc/adduser.conf":           "DSHELL=/bin/bash\n",
			"/usr/share/zoneinfo/Etc/UTC": "TZif",
		},
	}
}

// Opening a directory used to copy it out of the container, which archives
// its whole subtree, and its content then read as every file below it
// concatenated: file("/etc").content was all of /etc, and afero.Walk copied
// the subtree of every directory it visited.
func TestOpenDirectoryDoesNotCopyIt(t *testing.T) {
	archive := etcArchive()
	f, err := FileOpen(archive, "/etc", "ctr", nil, cat.New(&fakeContainer{}))
	require.NoError(t, err)
	assert.Empty(t, archive.copies)

	_, err = io.ReadAll(f)
	assert.ErrorIs(t, err, syscall.EISDIR)
	assert.Empty(t, archive.copies)
}

func TestOpenFileCopiesItOnRead(t *testing.T) {
	archive := etcArchive()
	f, err := FileOpen(archive, "/etc/hostname", "ctr", nil, cat.New(&fakeContainer{}))
	require.NoError(t, err)
	assert.Empty(t, archive.copies, "opening a file only stats it")

	data, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "c52f9e841644\n", string(data))
	assert.Equal(t, []string{"/etc/hostname"}, archive.copies)
}

func TestOpenSymlinkReadsItsTarget(t *testing.T) {
	f, err := FileOpen(etcArchive(), "/etc/localtime", "ctr", nil, cat.New(&fakeContainer{}))
	require.NoError(t, err)
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "TZif", string(data))
}

// A tmpfs mount such as /run is not part of the container's root filesystem
// the archive API reads, so its files were reported as present (the shell
// stat found them) with no content. nginx's master pid in /run/nginx.pid went
// unread, and with it the -g directives nginx runs with.
func TestOpenFileOnATmpfsReadsItInsideTheContainer(t *testing.T) {
	f, err := FileOpen(etcArchive(), "/run/nginx.pid", "ctr", nil, cat.New(&fakeContainer{}))
	require.NoError(t, err)
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "71\n", string(data))
}

func TestOpenMissingFile(t *testing.T) {
	_, err := FileOpen(etcArchive(), "/etc/nope", "ctr", nil, cat.New(&fakeContainer{}))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// A daemon that cannot answer is an error, not a missing file, and the
// in-container read is only a fallback for a path the archive API does not
// find.
func TestOpenWhenTheDaemonFails(t *testing.T) {
	archive := etcArchive()
	archive.err = fmt.Errorf("Cannot connect to the Docker daemon: %w", cerrdefs.ErrUnavailable)
	_, err := FileOpen(archive, "/run/nginx.pid", "ctr", nil, cat.New(&fakeContainer{}))
	require.Error(t, err)
	assert.NotErrorIs(t, err, os.ErrNotExist)
	assert.ErrorIs(t, err, cerrdefs.ErrUnavailable)
}

// countingContainer counts the commands run in the container.
type countingContainer struct {
	fakeContainer
	commands int
}

func (c *countingContainer) RunCommand(command string) (*shared.Command, error) {
	c.commands++
	return c.fakeContainer.RunCommand(command)
}

// Reading a file stats it for its size. The stat comes from the archive API
// answer Open already has, not from a command in the container per file.
func TestStatOfAnOpenedFile(t *testing.T) {
	runner := &countingContainer{}
	f, err := FileOpen(etcArchive(), "/etc/hostname", "ctr", nil, cat.New(runner))
	require.NoError(t, err)

	fi, err := f.Stat()
	require.NoError(t, err)
	assert.Equal(t, "hostname", fi.Name())
	assert.Equal(t, int64(13), fi.Size())
	assert.Equal(t, os.FileMode(0o644), fi.Mode())
	assert.False(t, fi.IsDir())
	assert.Equal(t, 0, runner.commands)

	dir, err := FileOpen(etcArchive(), "/etc", "ctr", nil, cat.New(runner))
	require.NoError(t, err)
	fi, err = dir.Stat()
	require.NoError(t, err)
	assert.True(t, fi.IsDir())
	assert.Equal(t, 0, runner.commands)
}

// The archive API's stat names no owner, so an opened file reports -1 until
// its content is read; then the owner the copied archive's tar header names
// for the content, without a command in the container. For a symlink that is
// the target's owner.
func TestStatOwnerAfterRead(t *testing.T) {
	runner := &countingContainer{}
	archive := etcArchive()
	archive.uids = map[string]int{"/etc/hostname": 0, "/usr/share/zoneinfo/Etc/UTC": 1000}
	for path, uid := range map[string]int64{"/etc/hostname": 0, "/etc/localtime": 1000} {
		f, err := FileOpen(archive, path, "ctr", nil, cat.New(runner))
		require.NoError(t, err)
		fi, err := f.Stat()
		require.NoError(t, err)
		assert.Equal(t, int64(-1), fi.Sys().(*shared.FileInfo).Uid, path)

		_, err = io.ReadAll(f)
		require.NoError(t, err)
		fi, err = f.Stat()
		require.NoError(t, err)
		assert.Equal(t, uid, fi.Sys().(*shared.FileInfo).Uid, path)
		assert.Equal(t, uid, fi.Sys().(*shared.FileInfo).Gid, path)
	}
	assert.Equal(t, 0, runner.commands)
}

// A path that was a regular file when it was opened and is something else
// when it is read (replaced by a FIFO) is not read.
func TestReadRefusesAFileNoLongerRegular(t *testing.T) {
	archive := etcArchive()
	f, err := FileOpen(archive, "/etc/hostname", "ctr", nil, cat.New(&fakeContainer{}))
	require.NoError(t, err)
	archive.stats["/etc/hostname"] = container.PathStat{Name: "hostname", Mode: os.ModeNamedPipe | 0o644}
	_, err = io.ReadAll(f)
	assert.ErrorIs(t, err, syscall.EINVAL)
	fi, err := f.Stat()
	require.NoError(t, err)
	assert.Equal(t, int64(-1), fi.Sys().(*shared.FileInfo).Uid, "no owner for content not read")
}

// limitedStream is the tar stream of CopyFromContainer, with a count of what
// was read from it and of how often it was closed. When block is set, a read
// past the bytes sent waits until the stream is closed, as a stalled HTTP body
// does until its request is cancelled.
type limitedStream struct {
	r      io.Reader
	block  bool
	read   int64
	closed chan struct{}
	once   sync.Once
}

func (s *limitedStream) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.read += int64(n)
	if err == io.EOF && s.block {
		<-s.closed
		return 0, errors.New("stream closed")
	}
	return n, err
}

func (s *limitedStream) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *limitedStream) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// limitedArchive is a container with a few paths, each with the stat the
// archive API answers and the tar entry it streams.
type limitedArchive struct {
	stats   map[string]container.PathStat
	headers map[string]*tar.Header
	bodies  map[string][]byte
	block   bool
	// statBlocks makes a stat wait for its context, as a daemon that does not
	// answer does
	statBlocks bool
	// raw, when set, is the stream a copy returns, whatever the path
	raw       io.Reader
	streams   []*limitedStream
	statCalls int
}

func (a *limitedArchive) ContainerStatPath(ctx context.Context, _ string, o client.ContainerStatPathOptions) (client.ContainerStatPathResult, error) {
	a.statCalls++
	if a.statBlocks {
		<-ctx.Done()
		return client.ContainerStatPathResult{}, ctx.Err()
	}
	st, ok := a.stats[o.Path]
	if !ok {
		return client.ContainerStatPathResult{}, fmt.Errorf("no %s: %w", o.Path, cerrdefs.ErrNotFound)
	}
	return client.ContainerStatPathResult{Stat: st}, nil
}

func (a *limitedArchive) CopyFromContainer(_ context.Context, _ string, o client.CopyFromContainerOptions) (client.CopyFromContainerResult, error) {
	st, ok := a.stats[o.SourcePath]
	if !ok {
		return client.CopyFromContainerResult{}, fmt.Errorf("no %s: %w", o.SourcePath, cerrdefs.ErrNotFound)
	}
	if a.raw != nil {
		s := &limitedStream{r: a.raw, closed: make(chan struct{})}
		a.streams = append(a.streams, s)
		return client.CopyFromContainerResult{Content: s, Stat: st}, nil
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := *a.headers[o.SourcePath]
	body := a.bodies[o.SourcePath]
	// the writer enforces the size of the header: a lying header is written by
	// hand, header block first and the body after it
	declared := hdr.Size
	hdr.Size = int64(len(body))
	_ = tw.WriteHeader(&hdr)
	_, _ = tw.Write(body)
	_ = tw.Flush()
	raw := buf.Bytes()
	if declared != hdr.Size {
		// patch the size field of the header block (octal, offset 124, 12 bytes)
		copy(raw[124:136], fmt.Sprintf("%011o\x00", declared))
		// the checksum of the block is recomputed: field at 148, 8 bytes
		copy(raw[148:156], []byte("        "))
		var sum int
		for _, b := range raw[:512] {
			sum += int(b)
		}
		copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
	}
	switch {
	case a.block:
		// the header and a part of the body, then the stream stalls
		raw = raw[:512+len(body)/2]
	case declared > hdr.Size:
		// a stream that ends before its header says
		raw = raw[:512+len(body)]
	}
	s := &limitedStream{r: bytes.NewReader(raw), block: a.block, closed: make(chan struct{})}
	a.streams = append(a.streams, s)
	return client.CopyFromContainerResult{Content: s, Stat: st}, nil
}

func regularEntry(name string, size int64) (container.PathStat, *tar.Header) {
	return container.PathStat{Name: name, Size: size, Mode: 0o644}, &tar.Header{Name: name, Mode: 0o644, Typeflag: tar.TypeReg, Size: size}
}

func newLimitedArchive() *limitedArchive {
	a := &limitedArchive{stats: map[string]container.PathStat{}, headers: map[string]*tar.Header{}, bodies: map[string][]byte{}}
	add := func(path, content string) {
		a.stats[path], a.headers[path] = regularEntry(path, int64(len(content)))
		a.bodies[path] = []byte(content)
	}
	add("/opt/app/lib/a.jar", "0123456789")
	add("/opt/app/big.jar", strings.Repeat("x", 1000))
	a.stats["/opt/app"] = container.PathStat{Name: "app", Mode: os.ModeDir | 0o755}
	// Measured: tomcat:10.1.34-jre21 on Docker 29.10.2, 2026-12-23: the daemon
	// answers a symlink, whether its target is relative or itself a link, with
	// the absolute, fully resolved target in LinkTarget.
	a.stats["/opt/app/current"] = container.PathStat{Name: "current", Mode: os.ModeSymlink | 0o777, LinkTarget: "/opt/app/lib/a.jar"}
	// regular files, so that only the link into them refuses
	for _, p := range []string{"/proc/1/environ", "/dev/zero"} {
		a.stats[p], a.headers[p] = regularEntry(p, 4)
		a.bodies[p] = []byte("DATA")
	}
	a.stats["/opt/app/to-proc"] = container.PathStat{Name: "to-proc", Mode: os.ModeSymlink | 0o777, LinkTarget: "/proc/1/environ"}
	a.stats["/opt/app/to-dev"] = container.PathStat{Name: "to-dev", Mode: os.ModeSymlink | 0o777, LinkTarget: "/dev/zero"}
	// Synthetic: a daemon does not answer these. A target that is a link, one
	// that is relative and one that is not clean are refused, not followed.
	a.stats["/opt/app/chain"] = container.PathStat{Name: "chain", Mode: os.ModeSymlink | 0o777, LinkTarget: "/opt/app/current"}
	a.stats["/opt/app/relative"] = container.PathStat{Name: "relative", Mode: os.ModeSymlink | 0o777, LinkTarget: "lib/a.jar"}
	a.stats["/opt/app/unclean"] = container.PathStat{Name: "unclean", Mode: os.ModeSymlink | 0o777, LinkTarget: "/opt/app/../app/lib/a.jar"}
	a.stats["/opt/app/dev"] = container.PathStat{Name: "dev", Mode: os.ModeDevice | os.ModeCharDevice | 0o666}
	a.stats["/opt/app/fifo"] = container.PathStat{Name: "fifo", Mode: os.ModeNamedPipe | 0o644}
	return a
}

func limitedFS(a *limitedArchive) *FS {
	return &FS{Container: "ctr", dockerClient: a, catFS: cat.New(&fakeContainer{})}
}

func readLimited(t *testing.T, fs *FS, name string, limit int64) ([]byte, error) {
	t.Helper()
	f, err := fs.OpenLimited(name, limit)
	if err != nil {
		return nil, err
	}
	return f.(interface{ Bytes() ([]byte, error) }).Bytes()
}

func TestOpenLimitedReadsARegularFileUnderTheLimit(t *testing.T) {
	a := newLimitedArchive()
	got, err := readLimited(t, limitedFS(a), "/opt/app/lib/a.jar", 100)
	require.NoError(t, err)
	assert.Equal(t, "0123456789", string(got))
	require.Len(t, a.streams, 1)
	assert.True(t, a.streams[0].isClosed(), "the stream is closed after the read")

	// through the io.Reader too, and a stat that says what the file is
	f, err := limitedFS(newLimitedArchive()).OpenLimited("/opt/app/lib/a.jar", 100)
	require.NoError(t, err)
	b, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "0123456789", string(b))
	fi, err := f.Stat()
	require.NoError(t, err)
	assert.True(t, fi.Mode().IsRegular())
	assert.Equal(t, int64(10), fi.Size())
}

func TestOpenLimitedRefusesAFileOverTheLimitBeforeCopyingIt(t *testing.T) {
	a := newLimitedArchive()
	_, err := limitedFS(a).OpenLimited("/opt/app/big.jar", 999)
	require.Error(t, err)
	assert.Empty(t, a.streams, "the stat says it is too big: nothing is copied")
}

// The stat is of the open; the header of the copy is what the read decides on.
// A file that grew since the stat is refused from its header, and the stream
// is closed with almost nothing read.
func TestOpenLimitedRefusesAFileThatGrewBeforeTheCopy(t *testing.T) {
	a := newLimitedArchive()
	f, err := limitedFS(a).OpenLimited("/opt/app/lib/a.jar", 100)
	require.NoError(t, err)
	a.headers["/opt/app/lib/a.jar"].Size = 1 << 30
	a.bodies["/opt/app/lib/a.jar"] = []byte(strings.Repeat("y", 4096))
	_, err = f.(interface{ Bytes() ([]byte, error) }).Bytes()
	require.Error(t, err)
	require.Len(t, a.streams, 1)
	assert.True(t, a.streams[0].isClosed())
	assert.Less(t, a.streams[0].read, int64(2048), "the body was not read")
}

// A header that claims fewer bytes than the stream holds is read for what it
// claims: the rest of the stream is not read.
func TestOpenLimitedReadsNoMoreThanTheHeaderSays(t *testing.T) {
	a := newLimitedArchive()
	a.headers["/opt/app/lib/a.jar"].Size = 4
	a.bodies["/opt/app/lib/a.jar"] = []byte(strings.Repeat("z", 100000))
	got, err := readLimited(t, limitedFS(a), "/opt/app/lib/a.jar", 100)
	require.NoError(t, err)
	assert.Equal(t, "zzzz", string(got))
	assert.Less(t, a.streams[0].read, int64(4096))
}

// A header that claims more than the stream holds is an error, with what was
// read before it kept for the caller to count.
func TestOpenLimitedFailsOnAStreamShorterThanItsHeader(t *testing.T) {
	a := newLimitedArchive()
	a.headers["/opt/app/lib/a.jar"].Size = 50
	got, err := readLimited(t, limitedFS(a), "/opt/app/lib/a.jar", 100)
	require.Error(t, err)
	assert.Len(t, got, 10)
	assert.True(t, a.streams[0].isClosed())
}

func TestOpenLimitedRefusesWhatIsNotARegularFile(t *testing.T) {
	a := newLimitedArchive()
	fs := limitedFS(a)
	for _, p := range []string{"/opt/app", "/opt/app/dev", "/opt/app/fifo"} {
		_, err := fs.OpenLimited(p, 100)
		assert.Error(t, err, p)
	}
	assert.Empty(t, a.streams)

	// swapped for a device or a symlink after the open: the header and the
	// stat of the copy refuse it
	f, err := fs.OpenLimited("/opt/app/lib/a.jar", 100)
	require.NoError(t, err)
	a.headers["/opt/app/lib/a.jar"].Typeflag = tar.TypeChar
	a.headers["/opt/app/lib/a.jar"].Size = 0
	a.bodies["/opt/app/lib/a.jar"] = nil
	_, err = f.(interface{ Bytes() ([]byte, error) }).Bytes()
	require.Error(t, err)
	assert.True(t, a.streams[0].isClosed())

}

// A path that became a symlink between the open and the copy is not followed
// by the read.
func TestOpenLimitedRefusesAFileSwappedForASymlink(t *testing.T) {
	a := newLimitedArchive()
	f, err := limitedFS(a).OpenLimited("/opt/app/current", 100)
	require.NoError(t, err)
	a.stats["/opt/app/lib/a.jar"] = container.PathStat{Name: "a.jar", Mode: os.ModeSymlink | 0o777, LinkTarget: "/etc/shadow"}
	_, err = f.(interface{ Bytes() ([]byte, error) }).Bytes()
	require.Error(t, err)
	assert.True(t, a.streams[0].isClosed())
}

// A symlink is read through the target the daemon names, which is stat'ed once
// and must be a regular file. One into /proc, /dev or /sys, a target that is
// itself a link, and one the daemon does not answer (relative, not clean), is
// refused without a copy.
func TestOpenLimitedFollowsSymlinksToRegularFilesOnly(t *testing.T) {
	fs := limitedFS(newLimitedArchive())
	for _, p := range []string{"/opt/app/current"} {
		got, err := readLimited(t, fs, p, 100)
		require.NoError(t, err, p)
		assert.Equal(t, "0123456789", string(got), p)
	}
	for _, p := range []string{"/opt/app/to-proc", "/opt/app/to-dev", "/opt/app/chain", "/opt/app/relative", "/opt/app/unclean"} {
		a := newLimitedArchive()
		_, err := limitedFS(a).OpenLimited(p, 100)
		assert.Error(t, err, p)
		assert.Empty(t, a.streams, p)
	}
}

// A stream that stops sending ends at the deadline, and is closed.
func TestOpenLimitedStopsAtTheDeadline(t *testing.T) {
	old := cat.LimitedReadTimeout
	cat.LimitedReadTimeout = 100 * time.Millisecond
	defer func() { cat.LimitedReadTimeout = old }()

	a := newLimitedArchive()
	a.block = true
	f, err := limitedFS(a).OpenLimited("/opt/app/lib/a.jar", 100)
	require.NoError(t, err)
	start := time.Now()
	_, err = f.(interface{ Bytes() ([]byte, error) }).Bytes()
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.True(t, a.streams[0].isClosed(), "the deadline closes the stream")
}

// Every stat has a deadline, not only the copy: a daemon that does not answer
// ends the open at cat.LimitedReadTimeout.
func TestOpenLimitedStopsAStatAtTheDeadline(t *testing.T) {
	old := cat.LimitedReadTimeout
	cat.LimitedReadTimeout = 100 * time.Millisecond
	defer func() { cat.LimitedReadTimeout = old }()

	a := newLimitedArchive()
	a.statBlocks = true
	start := time.Now()
	_, err := limitedFS(a).OpenLimited("/opt/app/current", 100)
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Equal(t, 1, a.statCalls)
}

// longNameStream is a tar stream of consecutive GNU long-name headers of 1 MiB
// each, which archive/tar reads one after the other before it returns an entry:
// without a limit under the tar reader it reads as many MiB as are sent.
type longNameStream struct {
	left  int
	chunk []byte
	sent  int64
}

func (s *longNameStream) Read(p []byte) (int, error) {
	if len(s.chunk) == 0 {
		if s.left == 0 {
			return 0, io.EOF
		}
		s.left--
		const size = 1 << 20
		hdr := make([]byte, 512)
		copy(hdr, "././@LongLink")
		copy(hdr[100:], "0000644\x00")
		copy(hdr[124:], fmt.Sprintf("%011o\x00", size))
		hdr[156] = 'L'
		copy(hdr[257:], "ustar  \x00")
		copy(hdr[148:], "        ")
		sum := 0
		for _, b := range hdr {
			sum += int(b)
		}
		copy(hdr[148:], fmt.Sprintf("%06o\x00 ", sum))
		s.chunk = append(hdr, make([]byte, size)...)
	}
	n := copy(p, s.chunk)
	s.chunk = s.chunk[n:]
	s.sent += int64(n)
	return n, nil
}

// Synthetic: a stream of long-name headers is read for at most the limit plus
// limitedStreamSlack, then refused.
func TestOpenLimitedBoundsTheStreamBelowTheTarReader(t *testing.T) {
	a := newLimitedArchive()
	stream := &longNameStream{left: 64}
	a.raw = stream
	_, err := readLimited(t, limitedFS(a), "/opt/app/lib/a.jar", 100)
	require.Error(t, err)
	assert.LessOrEqual(t, stream.sent, int64(100+limitedStreamSlack+(1<<20)), "read no more than the bound, plus what one read of the pipe holds")
	assert.True(t, a.streams[0].isClosed())
}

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
	"path"
	"sync"
	"syscall"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/fsutil"
)

// containerFiles is the part of the Docker API a File reads through.
type containerFiles interface {
	ContainerStatPath(ctx context.Context, containerID string, options client.ContainerStatPathOptions) (client.ContainerStatPathResult, error)
	CopyFromContainer(ctx context.Context, containerID string, options client.CopyFromContainerOptions) (client.CopyFromContainerResult, error)
}

func FileOpen(dockerClient containerFiles, path string, container string, conn *ContainerConnection, catFs *cat.Fs) (afero.File, error) {
	f := &File{
		path:         path,
		dockerClient: dockerClient,
		container:    container,
		connection:   conn,
		catFs:        catFs,
		uid:          -1,
		gid:          -1,
	}
	err := f.Open()
	return f, err
}

type File struct {
	path         string
	container    string
	dockerClient containerFiles
	connection   *ContainerConnection
	catFs        *cat.Fs

	// isDir is set for a directory, which has no content to read.
	isDir bool
	// viaCat is set for a file the Docker archive API cannot see, which is
	// read from inside the container instead.
	viaCat bool
	// stat is what the archive API reported when the file was opened
	stat container.PathStat
	// uid and gid own the content read, as the archive's tar header
	// reports them; -1 until the content is read.
	uid, gid int64

	// limit is set for a file opened by OpenLimited: its content is read once,
	// whole, for at most that many bytes and cat.LimitedReadTimeout (see
	// loadLimited). Bytes then holds what was read.
	limit int64
	// readPath is the path of the regular file the symlinks of path lead to,
	// which a limited read copies out of the container
	readPath string

	loadOnce sync.Once
	reader   *bytes.Reader
	data     []byte
	loadErr  error
}

// Open checks that the file exists. Its content is only fetched when it is
// read: afero.Walk and Readdir open every directory they visit, and copying
// a directory out of the container archives its whole subtree.
func (f *File) Open() error {
	stat, err := f.statFollow(f.path, 0)
	if err != nil {
		// a daemon that cannot answer does not say the file is missing
		if !cerrdefs.IsNotFound(err) {
			return &os.PathError{Op: "stat", Path: f.path, Err: err}
		}
		// The Docker archive API sees the container's root filesystem and
		// its volumes, but not a tmpfs mount such as /run. A file there
		// exists all the same, so it is read from inside the container.
		if _, catErr := f.catFs.Stat(f.path); catErr == nil {
			f.viaCat = true
			return nil
		}
		return os.ErrNotExist
	}
	f.isDir = stat.Mode.IsDir()
	f.stat = stat
	return nil
}

// statFollow stats path through the Docker archive API, following symlinks.
func (f *File) statFollow(path string, depth int) (container.PathStat, error) {
	if depth > maxSymlinkDepth {
		return container.PathStat{}, fmt.Errorf("too many levels of symbolic links: %s", path)
	}
	res, err := f.dockerClient.ContainerStatPath(context.Background(), f.container, client.ContainerStatPathOptions{Path: path})
	if err != nil {
		return container.PathStat{}, err
	}
	if len(res.Stat.LinkTarget) > 0 {
		return f.statFollow(res.Stat.LinkTarget, depth+1)
	}
	return res.Stat, nil
}

// content fetches the file's content on first use.
func (f *File) content() (*bytes.Reader, error) {
	f.loadOnce.Do(func() {
		f.reader, f.loadErr = f.load()
	})
	return f.reader, f.loadErr
}

func (f *File) load() (*bytes.Reader, error) {
	if f.limit > 0 {
		return f.loadLimited()
	}
	if f.isDir {
		return nil, &os.PathError{Op: "read", Path: f.path, Err: syscall.EISDIR}
	}

	if f.viaCat {
		cf, err := f.catFs.Open(f.path)
		if err != nil {
			return nil, err
		}
		defer cf.Close()
		data, err := io.ReadAll(cf)
		if err != nil {
			return nil, err
		}
		return bytes.NewReader(data), nil
	}

	r, stat, err := f.getFileDockerReader(f.path)
	if err != nil {
		return nil, os.ErrNotExist
	}
	defer r.Close()
	// The path was a regular file when it was opened. If it is anything else
	// now (it was replaced by a FIFO or a device), its content is not read.
	if !stat.Mode.IsRegular() {
		return nil, &os.PathError{Op: "read", Path: f.path, Err: syscall.EINVAL}
	}
	data, hdr, err := fsutil.ReadRegularFileFromTarStream(r)
	if err != nil {
		return nil, &os.PathError{Op: "read", Path: f.path, Err: err}
	}
	f.uid, f.gid = int64(hdr.Uid), int64(hdr.Gid)
	return bytes.NewReader(data), nil
}

func (f *File) Close() error {
	return nil
}

func (f *File) Name() string {
	return f.path
}

// Stat reports what the archive API said when the file was opened. Reading
// a file (afero.ReadFile) stats it for its size, and asking the container
// again cost an exec per file read: most of the three minutes the npm
// inventory of a running container took. The archive API's stat has no
// owner: until the content is read the owner is -1, after it the owner the
// copied archive's tar header names for the content read. FileInfo, which
// reports ownership, stats through the container.
func (f *File) Stat() (os.FileInfo, error) {
	if f.viaCat {
		return f.catFs.Stat(f.path)
	}
	return &shared.FileInfo{
		FName:    path.Base(f.path),
		FSize:    f.stat.Size,
		FMode:    f.stat.Mode,
		FIsDir:   f.stat.Mode.IsDir(),
		FModTime: f.stat.Mtime,
		Uid:      f.uid,
		Gid:      f.gid,
	}, nil
}

func (f *File) Sync() error {
	return errors.New("not implemented")
}

func (f *File) Truncate(size int64) error {
	return errors.New("not implemented")
}

func (f *File) Read(b []byte) (n int, err error) {
	r, err := f.content()
	if err != nil {
		return 0, err
	}
	return r.Read(b)
}

func (f *File) ReadAt(b []byte, off int64) (n int, err error) {
	r, err := f.content()
	if err != nil {
		return 0, err
	}
	return r.ReadAt(b, off)
}

func (f *File) Readdir(count int) (res []os.FileInfo, err error) {
	return f.catFs.ReadDir(f.path)
}

// Readdirnames lists every entry of the directory: files, links and
// subdirectories, dotfiles included. It used to run `find <dir> -maxdepth 1
// -type d`, which lists subdirectories only, so every Glob and directory
// listing over this transport lost its regular files (journald drop-ins,
// polkit actions, python packages). The cat filesystem already lists a
// directory this way for Readdir, so both now agree.
func (f *File) Readdirnames(n int) ([]string, error) {
	return cat.NewFile(f.catFs, f.path, false).Readdirnames(n)
}

func (f *File) Seek(offset int64, whence int) (int64, error) {
	return 0, errors.New("not implemented")
}

func (f *File) Write(b []byte) (n int, err error) {
	return 0, errors.New("not implemented")
}

func (f *File) WriteAt(b []byte, off int64) (n int, err error) {
	return 0, errors.New("not implemented")
}

func (f *File) WriteString(s string) (ret int, err error) {
	return 0, errors.New("not implemented")
}

// maxSymlinkDepth caps how many symlinks we follow before giving up,
// mirroring the Linux kernel's limit. It guards against symlink cycles
// (e.g. A->B->A) that would otherwise recurse forever, overflow the
// stack, and leak a reader on every frame.
const maxSymlinkDepth = 40

func (f *File) getFileDockerReader(path string) (io.ReadCloser, container.PathStat, error) {
	return f.getFileDockerReaderFollow(path, 0)
}

func (f *File) getFileDockerReaderFollow(path string, depth int) (io.ReadCloser, container.PathStat, error) {
	if depth > maxSymlinkDepth {
		return nil, container.PathStat{}, fmt.Errorf("too many levels of symbolic links: %s", path)
	}

	res, err := f.dockerClient.CopyFromContainer(context.Background(), f.container, client.CopyFromContainerOptions{SourcePath: path})
	if err != nil {
		return res.Content, res.Stat, err
	}

	// follow symlink if stat.LinkTarget is set
	if len(res.Stat.LinkTarget) > 0 {
		// close the reader we just opened before following the link,
		// otherwise each symlink hop leaks the tar stream / connection
		if res.Content != nil {
			res.Content.Close()
		}
		return f.getFileDockerReaderFollow(res.Stat.LinkTarget, depth+1)
	}

	return res.Content, res.Stat, err
}

// returns a TarReader stream the caller is responsible for closing the stream
func (f *File) Tar() (io.ReadCloser, error) {
	r, _, err := f.getFileDockerReader(f.path)
	return r, err
}

// func (f *File) Exists() bool {
// 	if strings.HasPrefix(f.path, "/proc") {
// 		entries := f.procls()
// 		for i := range entries {
// 			if entries[i] == f.path {
// 				return true
// 			}
// 		}
// 		return false
// 	}

// 	r, _, err := f.getFileReader(f.path)
// 	if err != nil {
// 		return false
// 	}
// 	r.Close()
// 	return true
// }

// limitedStreamSlack is how much more than the file's content is read from the
// archive stream: the tar header and its padding, and the extended headers a
// stream may carry (archive/tar reads those up to 1 MiB each).
const limitedStreamSlack = 2 << 20

// openLimitedFile opens a regular file for a read of at most limit bytes,
// within cat.LimitedReadTimeout for the stats it makes. The path is stat'ed
// through the container's archive API, which the daemon resolves inside the
// container: a symlink in the path is resolved by the daemon, and a final
// symlink is answered with an absolute, fully resolved LinkTarget. That target
// is stat'ed once and must be a regular file that is no link itself; a target
// in /proc, /dev or /sys is refused, and a relative or unresolved one too (the
// daemon does not answer those). Only a regular file of at most limit bytes is
// opened. Nothing is copied out of the container here; the content is read,
// bounded, on the first read, which has a budget of its own.
//
// An error of the archive API is returned as it is, a NotFound included: it is
// not retried through a command in the container.
func openLimitedFile(dockerClient containerFiles, name string, limit int64, ctr string, catFs *cat.Fs) (*File, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cat.LimitedReadTimeout)
	defer cancel()
	stat := func(p string) (container.PathStat, error) {
		res, err := dockerClient.ContainerStatPath(ctx, ctr, client.ContainerStatPathOptions{Path: p})
		if err != nil {
			if ctx.Err() != nil {
				err = os.ErrDeadlineExceeded
			}
			return container.PathStat{}, err
		}
		return res.Stat, nil
	}
	refuse := func(why string) (*File, error) {
		return nil, &os.PathError{Op: "open", Path: name, Err: errors.New(why)}
	}
	readPath := name
	st, err := stat(name)
	if err != nil {
		return nil, err
	}
	if target := st.LinkTarget; target != "" {
		if !path.IsAbs(target) || path.Clean(target) != target {
			return refuse("symbolic link target is not resolved")
		}
		if !isDockerClientSupported(target) {
			return refuse("symbolic link into /proc, /dev or /sys")
		}
		readPath = target
		if st, err = stat(target); err != nil {
			return nil, err
		}
		if st.LinkTarget != "" {
			return refuse("symbolic link to a symbolic link")
		}
	}
	if !st.Mode.IsRegular() {
		return refuse("not a regular file")
	}
	if st.Size > limit {
		return refuse("file is over the limit")
	}
	return &File{
		path:         name,
		dockerClient: dockerClient,
		container:    ctr,
		catFs:        catFs,
		uid:          -1,
		gid:          -1,
		stat:         st,
		limit:        limit,
		readPath:     readPath,
	}, nil
}

// loadLimited copies the file out of the container and reads it, for at most
// f.limit bytes and cat.LimitedReadTimeout. The decision is made on the tar
// header, which comes before the content: anything but a regular file, or one
// whose header says it is over the limit, is refused without reading it, and
// the stream is closed on every path. The header is not trusted for the
// amount read: no more is read than the header says (which is at most the
// limit), and the stream below the tar reader has a limit of its own. The
// deadline cancels the request and closes the stream, so that a stream that
// stops sending ends the read. What was read before an error is kept, so
// that the caller can count it.
func (f *File) loadLimited() (*bytes.Reader, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cat.LimitedReadTimeout)
	defer cancel()
	fail := func(err error) (*bytes.Reader, error) {
		if ctx.Err() != nil {
			err = os.ErrDeadlineExceeded
		}
		return nil, &os.PathError{Op: "read", Path: f.path, Err: err}
	}
	res, err := f.dockerClient.CopyFromContainer(ctx, f.container, client.CopyFromContainerOptions{SourcePath: f.readPath})
	if err != nil {
		return fail(err)
	}
	if res.Content == nil {
		return fail(errors.New("no content"))
	}
	defer res.Content.Close()
	stop := context.AfterFunc(ctx, func() { res.Content.Close() })
	defer stop()

	if res.Stat.LinkTarget != "" || !res.Stat.Mode.IsRegular() {
		// swapped since the open
		return fail(errors.New("not a regular file"))
	}
	tr := tar.NewReader(io.LimitReader(res.Content, f.limit+limitedStreamSlack))
	hdr, err := tr.Next()
	if err != nil {
		return fail(err)
	}
	// '\x00' is tar.TypeRegA, a regular file of old archives
	if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != '\x00' {
		return fail(errors.New("not a regular file"))
	}
	if hdr.Size < 0 || hdr.Size > f.limit {
		return fail(errors.New("file is over the limit"))
	}
	// exactly the size the header names (at most the limit), read into one
	// buffer: no second one is grown and copied on the way. A tar reader gives
	// no more than the header's size.
	data := make([]byte, hdr.Size)
	n, err := io.ReadFull(tr, data)
	data = data[:n]
	f.data = data
	if err != nil {
		return fail(err)
	}
	f.uid, f.gid = int64(hdr.Uid), int64(hdr.Gid)
	return bytes.NewReader(data), nil
}

// Bytes returns the content of a file opened by OpenLimited, read as
// loadLimited says, and used in place by the caller. On an error it returns
// what was read before it.
func (f *File) Bytes() ([]byte, error) {
	_, err := f.content()
	return f.data, err
}

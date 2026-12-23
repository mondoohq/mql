// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/kballard/go-shellquote"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/local/statutil"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

type FS struct {
	Container    string
	dockerClient containerFiles
	Connection   *ContainerConnection
	catFS        *cat.Fs
	runner       cat.CommandRunner
	// links keeps the readlink answers, like the stats catFS keeps
	links sync.Map
}

type readlinkResult struct {
	target string
	err    error
}

func (fs *FS) Name() string {
	return "dockerfs"
}

func (fs *FS) Create(name string) (afero.File, error) {
	return nil, errors.New("create not implemented")
}

func (fs *FS) Mkdir(name string, perm os.FileMode) error {
	return errors.New("mkdir not implemented")
}

func (fs *FS) MkdirAll(path string, perm os.FileMode) error {
	return errors.New("mkdirall not implemented")
}

func isDockerClientSupported(path string) bool {
	// This is incomplete. There are other things that are
	// unsupported like tmpfs and paths the user mounted
	// in the container.
	// See https://docs.docker.com/reference/cli/docker/container/cp/#corner-cases
	unsupported := []string{"/proc", "/dev", "/sys"}
	for _, v := range unsupported {
		if v == path || strings.HasPrefix(path, v+"/") {
			return false
		}
	}
	return true
}

func (fs *FS) Open(name string) (afero.File, error) {
	if isDockerClientSupported(name) {
		return FileOpen(fs.dockerClient, name, fs.Container, fs.Connection, fs.catFS)
	} else {
		return fs.catFS.Open(name)
	}
}

// BoundedWholeRead marks a file system whose OpenLimited bounds a read in size
// and time, and reads the file whole in memory: the detector of Java servers
// reads a path from a command line through such a file system only.
func (fs *FS) BoundedWholeRead() {}

// OpenLimited opens a regular file for a read of at most limit bytes within
// cat.LimitedReadTimeout, like the cat file system's OpenLimited, whatever the
// path is swapped for after the open. See openLimitedFile and loadLimited.
//
// It never falls back to a command in the container: a path the archive API
// does not find is NotFound, even where a shell would find it (a tmpfs, or a
// path through a link into /proc), because a command opens what the archive
// path closed (a FIFO swapped in blocks it, a device is opened). A path in
// /proc, /dev or /sys, however it is spelled, is refused.
func (fs *FS) OpenLimited(name string, limit int64) (afero.File, error) {
	if limit <= 0 || !path.IsAbs(name) {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrInvalid}
	}
	clean := path.Clean(name)
	if !isDockerClientSupported(clean) {
		return nil, &os.PathError{Op: "open", Path: name, Err: errors.New("the archive API does not read /proc, /dev or /sys, and no command is run for them")}
	}
	f, err := openLimitedFile(fs.dockerClient, clean, limit, fs.Container, fs.catFS)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (fs *FS) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	return nil, errors.New("openfile not implemented")
}

func (fs *FS) Remove(name string) error {
	return errors.New("remove not implemented")
}

func (fs *FS) RemoveAll(path string) error {
	return errors.New("removeall not implemented")
}

func (fs *FS) Rename(oldname, newname string) error {
	return errors.New("rename not implemented")
}

func (fs *FS) Stat(name string) (os.FileInfo, error) {
	return fs.catFS.Stat(name)
}

// LstatIfPossible reports a dangling symlink as the link itself, where Stat
// reports it as missing.
func (fs *FS) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	return fs.catFS.LstatIfPossible(name)
}

func (fs *FS) Chmod(name string, mode os.FileMode) error {
	return errors.New("chmod not implemented")
}

func (fs *FS) Chtimes(name string, atime time.Time, mtime time.Time) error {
	return errors.New("chtimes not implemented")
}

func (fs *FS) Chown(name string, uid, gid int) error {
	return errors.New("chown not implemented")
}

func (fs *FS) ReadDir(name string) ([]os.FileInfo, error) {
	return fs.catFS.ReadDir(name)
}

var _ afero.LinkReader = (*FS)(nil)

// ReadlinkIfPossible returns the target a symlink points at, without
// resolving it. The Docker archive API cannot read /proc, so the links
// there (a process's open file descriptors, its cwd) are read inside the
// container.
//
// Each answer readlink gives is kept for the life of the connection, except
// for paths under /proc, /sys and /dev, which change while the scan runs. A
// command that fails to run is not kept.
func (fs *FS) ReadlinkIfPossible(name string) (string, error) {
	if r, ok := fs.links.Load(name); ok {
		res := r.(readlinkResult)
		return res.target, res.err
	}
	cmd, err := fs.runner.RunCommand(shellquote.Join("readlink", argPath(name)))
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: name, Err: err}
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: name, Err: err}
	}
	res := readlinkResult{target: strings.TrimSuffix(string(out), "\n")}
	if cmd.ExitStatus != 0 {
		res = readlinkResult{err: &os.PathError{Op: "readlink", Path: name, Err: os.ErrInvalid}}
	}
	if !statutil.IsVolatilePath(name) {
		fs.links.Store(name, res)
	}
	return res.target, res.err
}

// argPath keeps a path that starts with a dash from being parsed as an
// option.
func argPath(path string) string {
	if strings.HasPrefix(path, "-") {
		return "./" + path
	}
	return path
}

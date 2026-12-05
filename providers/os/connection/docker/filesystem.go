// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/kballard/go-shellquote"
	"github.com/moby/moby/client"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

type FS struct {
	Container    string
	dockerClient *client.Client
	Connection   *ContainerConnection
	catFS        *cat.Fs
	runner       cat.CommandRunner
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
func (fs *FS) ReadlinkIfPossible(name string) (string, error) {
	cmd, err := fs.runner.RunCommand(shellquote.Join("readlink", argPath(name)))
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: name, Err: err}
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: name, Err: err}
	}
	if cmd.ExitStatus != 0 {
		return "", &os.PathError{Op: "readlink", Path: name, Err: os.ErrInvalid}
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

// argPath keeps a path that starts with a dash from being parsed as an
// option.
func argPath(path string) string {
	if strings.HasPrefix(path, "-") {
		return "./" + path
	}
	return path
}

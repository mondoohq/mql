// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package scp

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	scp_client "github.com/hnakamur/go-scp"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/local/statutil"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"golang.org/x/crypto/ssh"
)

func NewFs(commandRunner cat.CommandRunner, client *ssh.Client) *Fs {
	return &Fs{
		sshClient:     client,
		scpClient:     scp_client.NewSCP(client),
		commandRunner: commandRunner,
		catFs:         cat.New(commandRunner),
	}
}

// receiver copies one remote file. *scp_client.SCP is the implementation.
type receiver interface {
	Receive(srcFile string, dest io.Writer) (*scp_client.FileInfo, error)
}

type Fs struct {
	sshClient     *ssh.Client
	scpClient     receiver
	commandRunner cat.CommandRunner
	catFs         *cat.Fs
}

func (s Fs) Name() string { return "scpfs" }

func (s Fs) Create(name string) (afero.File, error) {
	return nil, errors.New("create not implemented")
}

func (s Fs) Mkdir(name string, perm os.FileMode) error {
	return errors.New("mkdir not implemented")
}

func (s Fs) MkdirAll(path string, perm os.FileMode) error {
	return errors.New("mkdirall not implemented")
}

func (s Fs) Open(path string) (afero.File, error) {
	// NOTE: procfs cannot be read via scp, so we fall-back to catfs all paths there
	if strings.HasPrefix(path, "/proc") {
		return s.catFs.Open(path)
	}

	f, err := FileOpen(s.scpClient, path)
	if err == nil {
		return f, nil
	}
	return s.openAfterScpFailure(path, err)
}

// openAfterScpFailure resolves a path scp could not copy. scp copies regular
// files only, and its error reply races with the remote scp exiting: the
// client often reports "failed to write scp replyOK reply: EOF" instead of
// the remote's message. A message that names the cause is mapped directly;
// otherwise the path is stat'ed. A missing path reads as fs.ErrNotExist, a
// directory is listed through the command runner, and any other file is read
// with cat, which reports a refusal as fs.ErrPermission.
func (s Fs) openAfterScpFailure(path string, scpErr error) (afero.File, error) {
	if err := classifyScpError(path, scpErr); err != nil {
		return nil, err
	}

	fi, err := s.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		}
		return nil, err
	}
	if fi.IsDir() {
		return cat.NewFile(s.catFs, path, false), nil
	}

	f, err := s.catFs.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// read now, so a refusal surfaces from Open as it does for scp
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	file := newFile(s.scpClient, path, data)
	file.info = fi
	return file, nil
}

// classifyScpError maps the remote scp's message for a path it could not
// copy to the standard error a local open returns. It returns nil when the
// message does not say why, for example when only the EOF of the race
// arrived.
func classifyScpError(path string, err error) error {
	msg := strings.TrimSpace(err.Error())
	switch {
	case strings.HasSuffix(msg, ": No such file or directory"):
		return &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	case strings.HasSuffix(msg, ": Permission denied"):
		return &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
	}
	return nil
}

func (s Fs) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	return nil, errors.New("openfile not implemented")
}

func (s Fs) Remove(name string) error {
	return errors.New("remove not implemented")
}

func (s Fs) RemoveAll(path string) error {
	return errors.New("removeall not implemented")
}

func (s Fs) Rename(oldname, newname string) error {
	return errors.New("rename not implemented")
}

func (s Fs) Stat(path string) (os.FileInfo, error) {
	// NOTE we cannot use s.scpClient.Receive(path, io.Discard) since it would not work with directories
	return statutil.New(s.commandRunner).Stat(path)
}

// Lstat reports a dangling symlink as the link itself, where Stat reports it
// as missing. Connection.FileInfo uses it as the primary call, so it must
// work for every path, not only links.
func (s Fs) Lstat(path string) (os.FileInfo, error) {
	return statutil.New(s.commandRunner).Lstat(path)
}

// LstatIfPossible satisfies afero.Lstater, so afero.Walk sees a dangling
// symlink instead of an error.
func (s Fs) LstatIfPossible(path string) (os.FileInfo, bool, error) {
	fi, err := s.Lstat(path)
	return fi, true, err
}

func (s Fs) Chmod(name string, mode os.FileMode) error {
	return errors.New("chmod not implemented")
}

func (s Fs) Chtimes(name string, atime time.Time, mtime time.Time) error {
	return errors.New("chtimes not implemented")
}

func (s Fs) Chown(name string, uid, gid int) error {
	return errors.New("chown not implemented")
}

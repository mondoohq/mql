// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cat

import (
	"context"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/kballard/go-shellquote"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/local/statutil"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// LimitedReadTimeout is how long a read of OpenLimited waits for its command. A
// read of a few MB over SSH with sudo takes well under a second (see the debug
// line "limited read"), so this leaves a wide margin and still bounds a scan
// that a stuck command would hold. When the time is up the read fails. A runner
// that takes a context (shared.ContextCommandRunner) gets the deadline and ends
// its command; the read also runs under the target's timeout command where there
// is one, which ends the command even if the connection could not.
var LimitedReadTimeout = 15 * time.Second

type CommandRunner interface {
	RunCommand(command string) (*shared.Command, error)
}

func New(cmdRunner CommandRunner) *Fs {
	return &Fs{
		commandRunner: cmdRunner,
		statter:       statutil.New(cmdRunner),
	}
}

// NewCached is New with stats kept for the life of the file system (see
// statutil.NewCached), for a connection that lives for one scan.
func NewCached(cmdRunner CommandRunner) *Fs {
	return &Fs{
		commandRunner: cmdRunner,
		statter:       statutil.NewCached(cmdRunner),
	}
}

type statter interface {
	Stat(name string) (os.FileInfo, error)
}

type lstatter interface {
	Lstat(name string) (os.FileInfo, error)
}

type Fs struct {
	commandRunner CommandRunner
	statter       statter
	base64        *bool
	// timeoutCmd is whether the target has a timeout command that takes
	// "timeout <seconds> <command>", once timeoutKnown
	timeoutMu    sync.Mutex
	timeoutKnown bool
	timeoutCmd   bool
}

func (cat *Fs) Name() string {
	return "Cat FS"
}

func (cat *Fs) useBase64encoding() bool {
	if cat.base64 != nil {
		return *cat.base64
	}

	b := cat.base64available()
	cat.base64 = &b
	return b
}

func (cat *Fs) base64available() bool {
	cmd, err := cat.commandRunner.RunCommand("command -v base64")
	if err != nil {
		log.Debug().Msg("base64 command not found on target system")
		return false
	}
	log.Debug().Msg("use base64 encoding for data transfer")
	return cmd.ExitStatus == 0
}

// useTimeoutCommand reports whether the target has a timeout command, probed
// with "timeout 1 true". GNU coreutils, busybox 1.30 and later (older busybox
// takes "-t" and fails the probe) and FreeBSD have one; macOS and AIX do not, and
// on Windows timeout.exe fails the probe with exit status 1. Without it a bounded
// read is not wrapped. Only a definite answer is kept: when the probe could not
// run (a transport error, or no answer within the read's timeout) the read goes
// unwrapped and the next call probes again.
func (cat *Fs) useTimeoutCommand() bool {
	cat.timeoutMu.Lock()
	defer cat.timeoutMu.Unlock()
	if cat.timeoutKnown {
		return cat.timeoutCmd
	}
	ctx, cancel := context.WithTimeout(shared.WithRunOnlyCancel(context.Background()), LimitedReadTimeout)
	defer cancel()
	cmd, err := shared.RunCommandContext(ctx, cat.commandRunner, "timeout 1 true")
	if err != nil || cmd == nil {
		log.Debug().Err(err).Msg("could not probe for the timeout command on the target")
		return false
	}
	cat.timeoutKnown = true
	cat.timeoutCmd = cmd.ExitStatus == 0
	return cat.timeoutCmd
}

func (cat *Fs) Open(name string) (afero.File, error) {
	_, err := cat.statter.Stat(name)
	if err != nil {
		return nil, err
	}

	return NewFile(cat, name, cat.useBase64encoding()), nil
}

// OpenLimited opens a regular file that is read through "head -c", so that at
// most limit+1 bytes are read whatever the path is swapped for after the stat
// (a device such as /dev/zero, a file that grows): a caller that gets more than
// limit bytes knows the file is over its limit. The whole file is not read by
// cat, and a path that is not a regular file by the time of the read yields an
// error instead of content. head -c is in GNU coreutils, busybox and the BSDs;
// where it is missing the read fails. The read runs under LimitedReadTimeout.
func (cat *Fs) OpenLimited(name string, limit int64) (afero.File, error) {
	// an absolute path only: the name is part of a command line, where a
	// relative one could start with "#" (a comment that drops the rest of the
	// command) or with "-" (an option)
	if limit < 0 || !path.IsAbs(name) {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrInvalid}
	}
	fi, err := cat.statter.Stat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open", Path: name, Err: errors.New("not a regular file")}
	}
	f := NewFile(cat, name, cat.useBase64encoding())
	f.limit = limit + 1
	f.timeout = LimitedReadTimeout
	f.serverTimeout = cat.useTimeoutCommand()
	return f, nil
}

var NotImplemented = errors.New("not implemented")

// Stat follows symlinks the way os.Stat does: a dangling symlink does not
// exist.
func (cat *Fs) Stat(name string) (os.FileInfo, error) {
	return cat.statter.Stat(name)
}

// Lstat reports a dangling symlink as the link itself, as os.Lstat does. Any
// other symlink is reported with the target's metadata and fs.ModeSymlink.
func (cat *Fs) Lstat(name string) (os.FileInfo, error) {
	if l, ok := cat.statter.(lstatter); ok {
		return l.Lstat(name)
	}
	return cat.statter.Stat(name)
}

// ReadlinkIfPossible returns the target of a symbolic link, read with the
// target's readlink command.
func (cat *Fs) ReadlinkIfPossible(name string) (string, error) {
	arg := name
	if strings.HasPrefix(arg, "-") {
		arg = "./" + arg
	}
	cmd, err := cat.commandRunner.RunCommand(shellquote.Join("readlink", arg))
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

// LstatIfPossible satisfies afero.Lstater, so afero.Walk and FileInfo see a
// dangling symlink instead of an error.
func (cat *Fs) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	fi, err := cat.Lstat(name)
	return fi, true, err
}

func (cat *Fs) Create(name string) (afero.File, error) {
	return nil, NotImplemented
}

func (cat *Fs) Mkdir(name string, perm os.FileMode) error {
	return NotImplemented
}

func (cat *Fs) MkdirAll(path string, perm os.FileMode) error {
	return NotImplemented
}

func (cat *Fs) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	return nil, NotImplemented
}

func (cat *Fs) Remove(name string) error {
	return NotImplemented
}

func (cat *Fs) RemoveAll(path string) error {
	return NotImplemented
}

func (cat *Fs) Rename(oldname, newname string) error {
	return NotImplemented
}

func (cat *Fs) Chmod(name string, mode os.FileMode) error {
	return NotImplemented
}

func (cat *Fs) Chtimes(name string, atime time.Time, mtime time.Time) error {
	return NotImplemented
}

func (cat *Fs) Chown(name string, uid, gid int) error {
	return NotImplemented
}

func (cat *Fs) ReadDir(name string) ([]os.FileInfo, error) {
	file := NewFile(cat, name, false)
	defer file.Close()
	return file.Readdir(-1) // -1 is ignored, we read all files
}

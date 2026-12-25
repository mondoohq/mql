// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package runningbinaries

import (
	"errors"
	"os"
	"strconv"
	"syscall"

	"github.com/spf13/afero"
	"golang.org/x/sys/unix"
)

// openLocal opens a regular file of the scanner's own disk, and never opens
// anything else. A path comes from a command line a user controls, and the scan
// may run as root: opening a device (a watchdog that arms, a tty that becomes
// the controlling terminal) or a FIFO (releasing a writer) is an effect of the
// open itself, before any check of the handle can run. So the path is first
// opened with O_PATH, which resolves it (following symlinks) and gives a
// descriptor without opening the file: the driver's open is not called. That
// descriptor is fstat'ed and must be a regular file. Only then is the same
// inode opened for reading through /proc/self/fd/<n>, which opens what the
// descriptor refers to and not what the path names now, and the two are
// compared by device and inode. It needs /proc to be mounted in the scanner's
// own process; without it nothing is opened and no entry is reported.
func openLocal(p string) (afero.File, error) {
	pfd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer unix.Close(pfd)
	var before unix.Stat_t
	if err := unix.Fstat(pfd, &before); err != nil {
		return nil, &os.PathError{Op: "fstat", Path: p, Err: err}
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, &os.PathError{Op: "open", Path: p, Err: errors.New("not a regular file")}
	}
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(pfd), os.O_RDONLY|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &after); err != nil || after.Dev != before.Dev || after.Ino != before.Ino || after.Mode&unix.S_IFMT != unix.S_IFREG {
		f.Close()
		return nil, &os.PathError{Op: "open", Path: p, Err: errors.New("not the file that was checked")}
	}
	return f, nil
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows && !linux

package runningbinaries

import (
	"errors"
	"os"
	"syscall"

	"github.com/spf13/afero"
)

// openLocal opens a regular file of the scanner's own disk. Other Unixes have
// no O_PATH, so the path is stat'ed first (following symlinks) and refused
// unless it is a regular file: a device or a FIFO is not opened. It is then
// opened with O_NONBLOCK and O_NOCTTY, and the handle must be the inode that
// was stat'ed. A race remains here: the path can be replaced between the stat
// and the open, and that open then runs on whatever is there. The detector
// reads command lines from /proc and so runs on Linux only today; this keeps
// the build working elsewhere.
func openLocal(p string) (afero.File, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open", Path: p, Err: errors.New("not a regular file")}
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	hst, err := f.Stat()
	if err != nil || !hst.Mode().IsRegular() || !os.SameFile(st, hst) {
		f.Close()
		return nil, &os.PathError{Op: "open", Path: p, Err: errors.New("not the file that was checked")}
	}
	return f, nil
}

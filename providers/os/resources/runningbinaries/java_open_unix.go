// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package runningbinaries

import (
	"os"
	"syscall"

	"github.com/spf13/afero"
)

// openLocal opens a path of the scanner's own disk for reading without waiting
// for it: with O_NONBLOCK the open of a FIFO returns at once instead of when a
// writer shows up, and a device is opened without being read. What it is, is
// decided on the handle by the caller.
func openLocal(p string) (afero.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// listLocalDir lists a directory opened the same way, nothing for anything that
// is not one by the handle's mode.
func listLocalDir(dir string) []string {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.IsDir() {
		return nil
	}
	names, _ := f.Readdirnames(-1)
	return names
}

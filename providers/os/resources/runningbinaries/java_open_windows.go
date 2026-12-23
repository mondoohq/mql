// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package runningbinaries

import (
	"os"

	"github.com/spf13/afero"
)

// openLocal opens a path of the scanner's own disk for reading. Windows has no
// FIFO to wait for in a path, and the detector only runs on Linux; what it is,
// is decided on the handle.
func openLocal(p string) (afero.File, error) {
	return os.OpenFile(p, os.O_RDONLY, 0)
}

// listLocalDir lists a directory, nothing for anything that is not one by the
// handle's mode.
func listLocalDir(dir string) []string {
	f, err := os.OpenFile(dir, os.O_RDONLY, 0)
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

// sysOwner: the local disk of Windows has no owners of this kind, so the access
// check of a path finds none and fails closed.
func sysOwner(fi os.FileInfo) (uid, gid int64, ok bool) { return 0, 0, false }

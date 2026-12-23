// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package runningbinaries

import (
	"os"
	"syscall"
)

// listLocalDir lists a directory. It is opened with O_DIRECTORY, so that the
// open of anything that is not a directory fails in the kernel before a driver
// or a FIFO sees it, and without waiting or becoming a controlling terminal.
func listLocalDir(dir string) []string {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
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

// sysOwner is the owner of a file of the local disk.
func sysOwner(fi os.FileInfo) (uid, gid int64, ok bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Uid), int64(st.Gid), true
	}
	return 0, 0, false
}

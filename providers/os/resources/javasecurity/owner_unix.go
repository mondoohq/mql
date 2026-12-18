// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package javasecurity

import (
	"io/fs"
	"syscall"
)

// localOwner returns the uid of a file on the local file system.
func localOwner(fi fs.FileInfo) (int64, bool) {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(s.Uid), true
	}
	return 0, false
}

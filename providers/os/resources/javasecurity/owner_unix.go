// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package javasecurity

import (
	"io/fs"
	"syscall"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

// fileOwner returns the uid that owns the file, when the file system reports
// one: a remote connection's shared.FileInfo or the local stat.
func fileOwner(fi fs.FileInfo) (int64, bool) {
	switch s := fi.Sys().(type) {
	case *shared.FileInfo:
		return s.Uid, true
	case *syscall.Stat_t:
		return int64(s.Uid), true
	}
	return 0, false
}

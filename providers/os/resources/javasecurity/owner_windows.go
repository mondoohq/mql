// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package javasecurity

import (
	"io/fs"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

// fileOwner returns the uid that owns the file, when the file system reports
// one: a remote connection's shared.FileInfo.
func fileOwner(fi fs.FileInfo) (int64, bool) {
	if s, ok := fi.Sys().(*shared.FileInfo); ok {
		return s.Uid, true
	}
	return 0, false
}

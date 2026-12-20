// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package resources

import (
	"syscall"
	"time"
)

// sysFileMeta reads the access time from the operating system's stat result.
// Windows records no inode change time, and a file index is not part of it.
func sysFileMeta(sys any, m *fileMeta) {
	d, ok := sys.(*syscall.Win32FileAttributeData)
	if !ok {
		return
	}
	m.accessed = time.Unix(0, d.LastAccessTime.Nanoseconds())
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package resources

import (
	"syscall"
	"time"
)

// sysFileMeta reads the access time, the change time and the inode from the
// operating system's stat result.
func sysFileMeta(sys any, m *fileMeta) {
	st, ok := sys.(*syscall.Stat_t)
	if !ok {
		return
	}
	m.accessed = time.Unix(st.Atim.Unix())
	m.changed = time.Unix(st.Ctim.Unix())
	m.inode = st.Ino
	m.hasInode = true
}

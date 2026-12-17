// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build darwin

package resources

import (
	"golang.org/x/sys/unix"
)

// darwinProcessEnviron returns the NUL-separated environment of a local
// process from the kern.procargs2 sysctl. Without root, macOS 27.2 returns it
// only for the calling process itself: for any other process, the same user's
// included, the buffer ends after the arguments and the result is empty.
// Nil when the sysctl fails.
func darwinProcessEnviron(pid int64) []byte {
	buf, err := unix.SysctlRaw("kern.procargs2", int(pid))
	if err != nil {
		return nil
	}
	return parseProcArgs2(buf)
}

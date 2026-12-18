// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package resources

import (
	"os"
)

// isOSFileStat reports whether fi came from the os package, the only stat
// type os.SameFile compares. A *syscall.Stat_t from Sys() does not show
// that: afero's MemMapFs returns one from v1.16, and os.SameFile answers
// false for it. os.SameFile of a stat with itself is true exactly when the
// stat is the os package's own.
func isOSFileStat(fi os.FileInfo) bool {
	return os.SameFile(fi, fi)
}

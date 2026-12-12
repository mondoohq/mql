// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io/fs"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

// procSelf is present on every running Linux kernel: procfs links it to the
// process that reads it. A container image, a `docker export` and a disk
// snapshot hold at most an empty /proc mount point.
const procSelf = "/proc/self"

// hasNoRunningSystem reports whether the connection reads a filesystem with no
// kernel behind it: a container image, a container read from an export, or a
// mounted disk. Interfaces, routes, neighbors and processes exist only on a
// running system, and both ways of reading them fail there: no command runs,
// and /proc and /sys hold nothing.
//
// A connection that runs commands has a running system. A filesystem
// connection to the root of a live host does not run commands, but its
// /proc/self is there, so it still reads procfs and sysfs.
func hasNoRunningSystem(conn shared.Connection) bool {
	if conn.Capabilities().Has(shared.Capability_RunCommand) {
		return false
	}
	_, err := conn.FileSystem().Stat(procSelf)
	return errors.Is(err, fs.ErrNotExist)
}

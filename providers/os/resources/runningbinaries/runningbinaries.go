// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package runningbinaries lists the executables of running processes, finds
// the installed package that owns each one, and identifies the software and
// version from the file itself, without running it.
package runningbinaries

import (
	"errors"

	"go.mondoo.com/mql/llx"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

// Binary is one executable that at least one running process was started from.
type Binary struct {
	// Path is the executable's path on the asset.
	Path string
	// ContentPath is where the running file's bytes are read from, when it
	// differs from Path: on Linux /proc/<pid>/exe, for a file a package
	// upgrade replaced or deleted at Path, which /proc still holds.
	ContentPath string
	// Pids of the processes started from the binary, in ascending order.
	Pids []int64
	// System is set for a file that ships with the operating system rather
	// than with an installed package (Windows: under %SystemRoot%; macOS: on
	// the system volume or under System Integrity Protection).
	System bool
	// VersionInfo is the Windows version resource of the file. Nil on Linux.
	VersionInfo *PEVersionInfo
}

// PEVersionInfo is the part of a Windows version resource that identifies
// the software a file belongs to.
type PEVersionInfo struct {
	ProductName    string
	ProductVersion string
	FileVersion    string
	CompanyName    string
	// FileDescription names the file itself, which a component of a larger
	// product, such as Windows, describes better than its ProductName.
	FileDescription string
}

// ProcessState says why a process has no package-owned file to name: it
// runs no file, a file outside the asset's file system, or one that could
// not be read or is gone from its path.
type ProcessState int

const (
	// StateKernel is the kernel itself or one of its threads, which run no
	// executable file.
	StateKernel ProcessState = iota + 1
	// StateFileless is a process started from memory (a memfd on Linux),
	// with no file at any path.
	StateFileless
	// StateForeignRoot is a process whose executable is a file of another
	// root file system, such as a container's.
	StateForeignRoot
	// StateUnreadable is a process whose executable the scan was refused.
	StateUnreadable
	// StateReplaced is a process still running a file that was since
	// deleted or replaced at its path. It is listed under that path, whose
	// current file is not the one it runs.
	StateReplaced
)

// List returns the executables of the asset's running processes, one entry
// per file. A connection that cannot run commands (a container image, a
// disk snapshot) reaches no running system, so it has no running binaries.
func List(conn shared.Connection) ([]Binary, error) {
	bins, _, err := ListWithProcessStates(conn)
	return bins, err
}

// ListWithProcessStates is List, and also returns the state of every process
// that the list does not account for with the file it runs, read in the same
// pass. On Linux a process in neither was not running when the list was read.
// macOS and Windows report no states.
func ListWithProcessStates(conn shared.Connection) ([]Binary, map[int64]ProcessState, error) {
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return []Binary{}, nil, nil
	}
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil {
		return nil, nil, errors.New("cannot list running binaries: no platform information")
	}
	var bins []Binary
	var err error
	switch {
	case asset.Platform.IsFamily("windows"):
		bins, err = listWindows(conn)
	case asset.Platform.IsFamily("linux"):
		return listLinux(conn)
	case asset.Platform.IsFamily("darwin"):
		bins, err = listDarwin(conn)
	default:
		return nil, nil, llx.NotApplicable(errors.New("running binaries are only supported on Linux, macOS and Windows, not on " + asset.Platform.Name))
	}
	return bins, nil, err
}

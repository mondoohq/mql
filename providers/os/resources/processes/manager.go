// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"errors"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh"
)

type OSProcess struct {
	Pid     int64
	Command string
	// Argv is the process's argv split where the kernel separates it, empty
	// for a kernel thread, or nil when the manager only has the space-joined
	// Command.
	Argv       []string
	Executable string
	State      string
	// Uid is the effective user ID, nil where the manager does not read it
	// (Windows, and containers listed through the Docker API)
	Uid *int64
}

type OSProcessManager interface {
	Name() string
	Exists(pid int64) (bool, error)
	Process(pid int64) (*OSProcess, error)
	List() ([]*OSProcess, error)
	// ListSocketInodesByProcess returns the inodes of the sockets each process
	// holds open, keyed by pid. It is separate from List because only ports
	// needs it, and it is the expensive part.
	ListSocketInodesByProcess() (map[int64]plugin.TValue[[]int64], error)
}

func ResolveManager(conn shared.Connection) (OSProcessManager, error) {
	var pm OSProcessManager

	asset := conn.Asset()
	if asset == nil || asset.Platform == nil {
		return nil, errors.New("cannot find OS information for package detection")
	}

	// procfs over ssh is super slow, lets deactivate until we have a faster approach
	disableProcFs := false
	switch conn.(type) {
	case *ssh.Connection:
		disableProcFs = true
	case *mock.Connection:
		disableProcFs = true
	}

	pf := asset.Platform
	switch {
	case pf.Runtime == "docker container":
		pm = &DockerTopManager{conn: conn}
	case pf.IsFamily("linux") && !disableProcFs:
		pm = &LinuxProcManager{conn: conn}
	case pf.IsFamily("unix"):
		pm = &UnixProcessManager{conn: conn, platform: pf}
	case pf.IsFamily("windows"):
		pm = &WindowsProcessManager{conn: conn}
	default:
		return nil, errors.New("could not detect suitable process manager for platform: " + pf.Name)
	}

	return pm, nil
}

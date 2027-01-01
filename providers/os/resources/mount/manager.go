// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mount

import (
	"slices"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

type MountPoint struct {
	Device     string
	MountPoint string
	FSType     string
	Options    map[string]string
	// Unmounted is true for an access path that carries no file system, such
	// as a Windows drive letter assigned to an empty optical drive, and for an
	// entry read from /etc/fstab rather than from the running system.
	Unmounted bool
	// Overmounted is true for a mount hidden by a later mount on the same
	// path. It is still mounted, but the path shows the later mount.
	Overmounted bool
	// Usage is the capacity of the mount when the listing itself carries it
	// (Windows). It is nil where capacity comes from df, or was not measured.
	Usage *DfEntry
}

type OperatingSystemMountManager interface {
	Name() string
	List() ([]MountPoint, error)
}

func ResolveManager(conn shared.Connection) (OperatingSystemMountManager, error) {
	var mm OperatingSystemMountManager

	pf := conn.Asset().Platform
	if pf == nil {
		return nil, errors.New("missing platform information")
	}

	if pf.Name == "solaris" {
		mm = &SolarisMountManager{conn: conn}
	} else if pf.Name == "aix" {
		mm = &AixMountManager{conn: conn}
	} else if pf.IsFamily("windows") {
		mm = &WindowsMountManager{conn: conn}
	} else if pf.IsFamily("linux") {
		mm = &LinuxMountManager{conn: conn}
	} else if pf.IsFamily("unix") {
		mm = &UnixMountManager{conn: conn}
	}

	if mm == nil {
		return nil, errors.New("could not detect suitable mount manager for platform: " + pf.Name)
	}

	return mm, nil
}

type LinuxMountManager struct {
	conn shared.Connection
}

func (s *LinuxMountManager) Name() string {
	return "Linux Mount Manager"
}

func (s *LinuxMountManager) List() ([]MountPoint, error) {
	// `mount` carries the richest output, but plenty of hosts have a command
	// capability and no util-linux to answer with: the immutable and distroless
	// images in particular. /proc/mounts lists the same mounts, so reach for it
	// when the command cannot answer rather than failing the whole resource.
	if s.conn.Capabilities().Has(shared.Capability_RunCommand) {
		if mounts, ok := s.mountsBehindMtab(); ok {
			return mounts, nil
		}
		mounts, err := s.mountsFromCommand()
		if err == nil {
			return mounts, nil
		}
		if !s.conn.Capabilities().Has(shared.Capability_File) {
			return nil, err
		}
		log.Debug().Err(err).Msg("mql[mount]> could not read mounts with the mount command, reading them from the filesystem")
	}

	if s.conn.Capabilities().Has(shared.Capability_File) {
		return mountsFromFSLinux(s.conn.FileSystem())
	}

	return nil, errors.New("mount not supported for provided transport")
}

// staleMtabCommand prints the kernel's mount table where /etc/mtab is a file of
// its own (RHEL 6, Ubuntu 14.04) instead of a link to that table. The mount
// command prints the file there, which mount only updates as it is used:
// `mount -n` and the mounts the kernel or an initramfs makes are missing, and
// after `mount -n -o remount,exec` it still says noexec.
const staleMtabCommand = "[ -f /etc/mtab ] && [ ! -L /etc/mtab ] && cat /proc/mounts"

// mountsBehindMtab returns the kernel's mount table on a host with such an
// /etc/mtab, and false on every other host.
func (s *LinuxMountManager) mountsBehindMtab() ([]MountPoint, bool) {
	cmd, err := s.conn.RunCommand(staleMtabCommand)
	if err != nil || cmd.ExitStatus != 0 {
		return nil, false
	}
	mounts := ParseLinuxProcMount(cmd.Stdout)
	// The kernel lists its initial rootfs below the real root. No tool shows it.
	if slices.ContainsFunc(mounts, func(m MountPoint) bool { return m.MountPoint == "/" && m.FSType != "rootfs" }) {
		mounts = slices.DeleteFunc(mounts, func(m MountPoint) bool { return m.MountPoint == "/" && m.FSType == "rootfs" })
	}
	return mounts, len(mounts) > 0
}

func (s *LinuxMountManager) mountsFromCommand() ([]MountPoint, error) {
	cmd, err := s.conn.RunCommand("mount")
	if err != nil {
		return nil, errors.Wrap(err, "could not run the mount command")
	}
	if cmd.ExitStatus != 0 {
		return nil, errors.Newf("the mount command exited with %d", cmd.ExitStatus)
	}

	mounts := ParseLinuxMountCmd(cmd.Stdout)
	// A running Linux host always has at least a root mount, so an empty result
	// means the command did not answer, not that nothing is mounted.
	if len(mounts) == 0 {
		return nil, errors.New("the mount command reported no mounts")
	}
	return mounts, nil
}

type UnixMountManager struct {
	conn shared.Connection
}

func (s *UnixMountManager) Name() string {
	return "Unix Mount Manager"
}

func (s *UnixMountManager) List() ([]MountPoint, error) {
	cmd, err := s.conn.RunCommand("mount")
	if err != nil {
		return nil, errors.Wrap(err, "could not run mount command")
	}
	// Without this the stderr of a failed mount command parses to an empty list
	// and reports as "nothing is mounted".
	if cmd.ExitStatus != 0 {
		return nil, errors.Newf("the mount command exited with %d", cmd.ExitStatus)
	}

	return unixMountParser(s.conn.Asset().Platform)(cmd.Stdout), nil
}

type SolarisMountManager struct {
	conn shared.Connection
}

func (s *SolarisMountManager) Name() string {
	return "Solaris Mount Manager"
}

func (s *SolarisMountManager) List() ([]MountPoint, error) {
	cmd, err := s.conn.RunCommand("mount -v")
	if err != nil {
		return nil, errors.Wrap(err, "could not run mount command")
	}
	if cmd.ExitStatus != 0 {
		return nil, errors.Newf("the mount command exited with %d", cmd.ExitStatus)
	}

	mounts := ParseSolarisMountCmd(cmd.Stdout)
	// A running system always has a root mount, so an empty result means the
	// output was not understood, not that nothing is mounted.
	if len(mounts) == 0 {
		return nil, errors.New("the mount command reported no mounts")
	}
	return mounts, nil
}

type AixMountManager struct {
	conn shared.Connection
}

func (s *AixMountManager) Name() string {
	return "AIX Mount Manager"
}

func (s *AixMountManager) List() ([]MountPoint, error) {
	cmd, err := s.conn.RunCommand("mount")
	if err != nil {
		return nil, errors.Wrap(err, "could not run mount command")
	}
	if cmd.ExitStatus != 0 {
		return nil, errors.Newf("the mount command exited with %d", cmd.ExitStatus)
	}

	mounts := ParseAixMountCmd(cmd.Stdout)
	// A running system always has a root mount, so an empty result means the
	// output was not understood, not that nothing is mounted.
	if len(mounts) == 0 {
		return nil, errors.New("the mount command reported no mounts")
	}
	return mounts, nil
}

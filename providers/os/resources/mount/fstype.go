// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mount

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// FSClass says where the files of a filesystem live.
type FSClass int

const (
	// FSLocal is a filesystem whose files are stored on the host: a disk,
	// a partition, an image or memory (tmpfs). Every type not listed in
	// nonLocalFSTypes is local.
	FSLocal FSClass = iota
	// FSRemote is a filesystem served by another host.
	FSRemote
	// FSPseudo is a filesystem the kernel synthesizes, which holds no stored
	// files (proc, sysfs, cgroup and the like).
	FSPseudo
)

func (c FSClass) String() string {
	switch c {
	case FSRemote:
		return "remote"
	case FSPseudo:
		return "pseudo"
	default:
		return "local"
	}
}

// nonLocalFSTypes is the one list of filesystem types that a local-only file
// search never enters. Types are matched in lower case, as the mount tables of
// Linux, macOS, the BSDs, AIX and Solaris write them. A type missing here is
// local, so a disk filesystem nobody listed is still searched.
var nonLocalFSTypes = map[string]FSClass{
	// remote: network filesystems
	"9p":              FSRemote, // virtio and WSL host shares
	"afpfs":           FSRemote, // macOS Apple Filing Protocol
	"afs":             FSRemote,
	"ceph":            FSRemote,
	"cifs":            FSRemote,
	"davfs":           FSRemote,
	"fuse.gcsfuse":    FSRemote,
	"fuse.glusterfs":  FSRemote,
	"fuse.gvfsd-fuse": FSRemote, // GNOME's view of network shares
	"fuse.rclone":     FSRemote,
	"fuse.s3fs":       FSRemote,
	"fuse.sshfs":      FSRemote,
	"fusefs.sshfs":    FSRemote, // FreeBSD
	"glusterfs":       FSRemote,
	"lustre":          FSRemote,
	"ncpfs":           FSRemote,
	"nfs":             FSRemote,
	"nfs3":            FSRemote, // AIX
	"nfs4":            FSRemote,
	"smb3":            FSRemote,
	"smbfs":           FSRemote, // macOS, FreeBSD, Solaris
	"sshfs":           FSRemote,
	"stnfs":           FSRemote, // AIX
	"webdav":          FSRemote, // macOS
	// The automounter mounts a share when a path below it is first read, so
	// walking into it mounts every share of the map.
	"autofs": FSRemote,

	// pseudo: synthesized by the kernel
	"ahafs":       FSPseudo, // AIX event infrastructure
	"binder":      FSPseudo,
	"binfmt_misc": FSPseudo,
	"bpf":         FSPseudo,
	"cgroup":      FSPseudo,
	"cgroup2":     FSPseudo,
	"configfs":    FSPseudo,
	"ctfs":        FSPseudo, // Solaris contracts
	"debugfs":     FSPseudo,
	"dev":         FSPseudo, // Solaris /dev
	"devfs":       FSPseudo, // macOS, FreeBSD, Solaris /devices
	"devpts":      FSPseudo,
	"devtmpfs":    FSPseudo,
	"efivarfs":    FSPseudo,
	"fd":          FSPseudo, // Solaris /dev/fd
	"fdescfs":     FSPseudo, // FreeBSD /dev/fd
	"fuse.lxcfs":  FSPseudo,
	"fusectl":     FSPseudo,
	"hugetlbfs":   FSPseudo,
	"kernfs":      FSPseudo, // NetBSD
	"linprocfs":   FSPseudo, // FreeBSD
	"linsysfs":    FSPseudo, // FreeBSD
	"mntfs":       FSPseudo, // Solaris /etc/mnttab
	"mqueue":      FSPseudo,
	"nfsd":        FSPseudo, // the NFS server's control files, not a share
	"nsfs":        FSPseudo,
	"objfs":       FSPseudo, // Solaris
	"proc":        FSPseudo,
	"procfs":      FSPseudo, // AIX, FreeBSD
	"pstore":      FSPseudo,
	"ptyfs":       FSPseudo, // NetBSD
	"rpc_pipefs":  FSPseudo,
	"securityfs":  FSPseudo,
	"selinuxfs":   FSPseudo,
	"sharefs":     FSPseudo, // Solaris
	"sysfs":       FSPseudo,
	"tracefs":     FSPseudo,
}

// ClassifyFSType says whether a filesystem type is local, remote or pseudo.
func ClassifyFSType(fstype string) FSClass {
	if c, ok := nonLocalFSTypes[strings.ToLower(strings.TrimSpace(fstype))]; ok {
		return c
	}
	return FSLocal
}

// LocalSearchScope is what a search of a directory tree has to leave out, and
// where else it has to look, to cover the local filesystems below its start.
type LocalSearchScope struct {
	// Prune holds the mount points below the start of the search that carry a
	// remote or pseudo filesystem and that a walk reaches, sorted: those
	// mounted on a local filesystem. A search neither reports nor enters them.
	// A non-local mount below another non-local one is left out, since no
	// walk reaches it.
	Prune []string
	// Starts holds the local mount points below the start of the search that
	// sit on a remote or pseudo filesystem, sorted, such as the tmpfs on
	// /dev/shm below the devtmpfs on /dev. The walk from the start never
	// reaches them, as it prunes the mount they sit on, so a search that
	// crosses filesystems searches each of them as well, with the same Prune.
	Starts []string
	// StartNonLocal is set when the start of the search itself lies on a
	// remote or pseudo filesystem. Such a search reports nothing from the
	// start's own filesystem, only what lies below Starts.
	StartNonLocal bool
}

// LocalSearch returns what a search starting at from leaves out to stay on
// local filesystems, from the mounts of the running system (LiveMounts).
// Mounts read from fstab rather than from the running system, and mounts
// marked Overmounted, are not what a path shows, so they are ignored.
// from must be an absolute, clean path.
//
// It fails rather than guess when a mount that holds from or lies below it
// has no filesystem type, or shares its path with another visible mount:
// either could put files on the wrong side of the line.
func LocalSearch(mounts []MountPoint, from string) (LocalSearchScope, error) {
	scope := LocalSearchScope{}
	if !path.IsAbs(from) || path.Clean(from) != from {
		return scope, fmt.Errorf("a local-only search needs an absolute, clean start path, not %q", from)
	}

	// the mount holding from is the longest mount point that contains it
	holder := ""
	holderClass := FSLocal
	type belowMount struct {
		mp    string
		class FSClass
	}
	below := []belowMount{}
	seen := map[string]struct{}{}
	for _, m := range mounts {
		if m.Unmounted || m.Overmounted || m.MountPoint == "" {
			continue
		}
		mp := path.Clean(m.MountPoint)
		isUnder := isBelow(mp, from)
		holds := isBelow(from, mp) || mp == from
		if !isUnder && !holds {
			continue
		}
		if _, dup := seen[mp]; dup {
			return LocalSearchScope{}, fmt.Errorf("cannot tell which filesystem is visible at %s: the mount table lists more than one mount there", mp)
		}
		seen[mp] = struct{}{}
		if strings.TrimSpace(m.FSType) == "" {
			return LocalSearchScope{}, fmt.Errorf("cannot tell whether the filesystem mounted at %s is local: the mount table names no filesystem type", mp)
		}
		class := ClassifyFSType(m.FSType)
		if holds && len(mp) >= len(holder) {
			holder = mp
			holderClass = class
		}
		if isUnder {
			below = append(below, belowMount{mp: mp, class: class})
		}
	}
	scope.StartNonLocal = holder != "" && holderClass != FSLocal

	// Each mount below from sits on the closest mount above it, or on the
	// filesystem holding from. A walk reaches a mount point only from a local
	// filesystem: a non-local mount there is pruned, and a local mount on a
	// non-local filesystem is a start of its own.
	for _, m := range below {
		parent := ""
		parentClass := holderClass
		for _, o := range below {
			if isBelow(m.mp, o.mp) && len(o.mp) > len(parent) {
				parent = o.mp
				parentClass = o.class
			}
		}
		switch {
		case m.class != FSLocal && parentClass == FSLocal:
			scope.Prune = append(scope.Prune, m.mp)
		case m.class == FSLocal && parentClass != FSLocal:
			scope.Starts = append(scope.Starts, m.mp)
		}
	}
	sort.Strings(scope.Prune)
	sort.Strings(scope.Starts)
	return scope, nil
}

// isBelow reports whether p lies strictly below dir. Both are clean,
// absolute paths.
func isBelow(p, dir string) bool {
	if dir == "/" {
		return p != "/"
	}
	return strings.HasPrefix(p, dir+"/")
}

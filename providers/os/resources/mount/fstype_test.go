// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mount_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/mount"
)

// Measured: `mount` in a privileged debian:12 container on Docker Desktop
// 29.10.1, 2026-12-07, with a tmpfs on /mnt/scratch, an sshfs mount of
// localhost on /mnt/remote, and an NFSv3 mount of a local export on /mnt/nfs.
const debianContainerMounts = `overlay on / type overlay (rw,relatime,lowerdir=/var/lib/desktop-containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/7543/fs:/var/lib/desktop-containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/7411/fs,upperdir=/var/lib/desktop-containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/7544/fs,workdir=/var/lib/desktop-containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/7544/work,nouserxattr)
proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
tmpfs on /dev type tmpfs (rw,nosuid,size=65536k,mode=755)
devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=666)
sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)
cgroup on /sys/fs/cgroup type cgroup2 (rw,nosuid,nodev,noexec,relatime)
mqueue on /dev/mqueue type mqueue (rw,nosuid,nodev,noexec,relatime)
shm on /dev/shm type tmpfs (rw,nosuid,nodev,noexec,relatime,size=65536k)
/dev/vda1 on /etc/hostname type ext4 (rw,relatime,discard,noauto_da_alloc)
/dev/vda1 on /etc/hosts type ext4 (rw,relatime,discard,noauto_da_alloc)
/dev/vda1 on /etc/resolv.conf type ext4 (rw,relatime,discard,noauto_da_alloc)
root@localhost:/srv/remote on /mnt/remote type fuse.sshfs (rw,nosuid,nodev,relatime,user_id=0,group_id=0,allow_other)
tmpfs on /mnt/scratch type tmpfs (rw,relatime)
nfsd on /proc/fs/nfsd type nfsd (rw,relatime)
tmpfs on /srv/nfsexport type tmpfs (rw,relatime)
127.0.0.1:/srv/nfsexport on /mnt/nfs type nfs (rw,relatime,vers=3,rsize=1048576,wsize=1048576,namlen=255,hard,nolock,fatal_neterrors=ENETDOWN:ENETUNREACH,proto=tcp,timeo=600,retrans=2,sec=sys,mountaddr=127.0.0.1,mountvers=3,mountport=42897,mountproto=udp,local_lock=all,addr=127.0.0.1)
`

// Measured: `mount` on macOS 27.2 (Apple silicon), 2026-12-07.
const macosMounts = `/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
/dev/disk3s6 on /System/Volumes/VM (apfs, local, noexec, journaled, noatime, nobrowse)
/dev/disk3s2 on /System/Volumes/Preboot (apfs, local, journaled, nobrowse)
/dev/disk3s4 on /System/Volumes/Update (apfs, local, journaled, nobrowse)
/dev/disk1s2 on /System/Volumes/xarts (apfs, local, noexec, journaled, noatime, nobrowse)
/dev/disk1s1 on /System/Volumes/iSCPreboot (apfs, local, journaled, nobrowse)
/dev/disk1s3 on /System/Volumes/Hardware (apfs, local, journaled, nobrowse)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect, root data)
map auto_home on /System/Volumes/Data/home (autofs, automounted, nobrowse)
/dev/disk3s3 on /Volumes/Recovery (apfs, local, journaled, nobrowse)
/dev/disk4s1 on /Volumes/Rex (hfs, local, nodev, nosuid, read-only, noowners, quarantine, mounted by tsmith)
`

func TestClassifyFSType(t *testing.T) {
	tests := []struct {
		fstype string
		want   mount.FSClass
	}{
		// Measured: the container and macOS mount tables above
		{"overlay", mount.FSLocal},
		{"ext4", mount.FSLocal},
		{"tmpfs", mount.FSLocal},
		{"apfs", mount.FSLocal},
		{"hfs", mount.FSLocal},
		{"fuse.sshfs", mount.FSRemote},
		{"nfs", mount.FSRemote},
		{"autofs", mount.FSRemote},
		{"proc", mount.FSPseudo},
		{"sysfs", mount.FSPseudo},
		{"cgroup2", mount.FSPseudo},
		{"devpts", mount.FSPseudo},
		{"mqueue", mount.FSPseudo},
		{"nfsd", mount.FSPseudo},
		{"devfs", mount.FSPseudo},
		// Fixture: testdata/aix73.toml, testdata/solaris114.toml
		{"jfs2", mount.FSLocal},
		{"nfs3", mount.FSRemote},
		{"procfs", mount.FSPseudo},
		{"ahafs", mount.FSPseudo},
		{"zfs", mount.FSLocal},
		{"lofs", mount.FSLocal},
		{"ctfs", mount.FSPseudo},
		{"mntfs", mount.FSPseudo},
		// Synthetic: case and padding do not change the class; no target showed this.
		{"NFS4", mount.FSRemote},
		{" cifs ", mount.FSRemote},
		// Synthetic: a type nobody listed is local, so it is still searched.
		{"bcachefs", mount.FSLocal},
		{"", mount.FSLocal},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, mount.ClassifyFSType(tt.fstype), tt.fstype)
	}
}

func TestLocalSearch(t *testing.T) {
	container := mount.ParseLinuxMountCmd(strings.NewReader(debianContainerMounts))
	macos := mount.ParseUnixMountCmd(strings.NewReader(macosMounts))

	tests := []struct {
		name      string
		mounts    []mount.MountPoint
		from      string
		want      []string
		starts    []string
		startNon  bool
		wantError string
	}{
		{
			// Measured: /proc/fs/nfsd and /sys/fs/cgroup sit below a pruned
			// mount and are left out; /dev, /dev/shm, /mnt/scratch and
			// /srv/nfsexport are tmpfs and searched.
			name:   "container root",
			mounts: container,
			from:   "/",
			want:   []string{"/dev/mqueue", "/dev/pts", "/mnt/nfs", "/mnt/remote", "/proc", "/sys"},
		},
		{
			name:   "container below the start",
			mounts: container,
			from:   "/mnt",
			want:   []string{"/mnt/nfs", "/mnt/remote"},
		},
		{
			name:     "container start on nfs",
			mounts:   container,
			from:     "/mnt/nfs/sub",
			startNon: true,
		},
		{
			name:     "container start is the proc mount",
			mounts:   container,
			from:     "/proc",
			startNon: true,
		},
		{
			name:   "container start on a tmpfs",
			mounts: container,
			from:   "/srv/nfsexport",
			want:   nil,
		},
		{
			// Measured: the autofs home map and devfs are left out; every
			// apfs and hfs volume is searched.
			name:   "macos root",
			mounts: macos,
			from:   "/",
			want:   []string{"/System/Volumes/Data/home", "/dev"},
		},
		{
			name:   "macos data volume",
			mounts: macos,
			from:   "/System/Volumes/Data",
			want:   []string{"/System/Volumes/Data/home"},
		},
		{
			// Synthetic: the mounts of an Ubuntu 27.04 host cut down to one
			// of each kind; testdata/ubuntu2704-mountinfo.toml has the full
			// table. The tmpfs on /dev/shm sits on the pruned devtmpfs on
			// /dev, so the walk from / never reaches it: it is a start of
			// its own. The devpts on /dev/pts is not pruned, since no walk
			// reaches it.
			name: "local mount below a pseudo mount",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ext4"},
				{MountPoint: "/dev", FSType: "devtmpfs"},
				{MountPoint: "/dev/shm", FSType: "tmpfs"},
				{MountPoint: "/dev/pts", FSType: "devpts"},
				{MountPoint: "/proc", FSType: "proc"},
				{MountPoint: "/mnt/nfs", FSType: "nfs"},
			},
			from:   "/",
			want:   []string{"/dev", "/mnt/nfs", "/proc"},
			starts: []string{"/dev/shm"},
		},
		{
			// Synthetic: a start on the devtmpfs has no local files of its
			// own, but the tmpfs below it has.
			name: "start on a pseudo mount above a local one",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ext4"},
				{MountPoint: "/dev", FSType: "devtmpfs"},
				{MountPoint: "/dev/shm", FSType: "tmpfs"},
				{MountPoint: "/dev/pts", FSType: "devpts"},
			},
			from:     "/dev",
			startNon: true,
			starts:   []string{"/dev/shm"},
		},
		{
			// Synthetic: a remote mount on a local mount that sits on a
			// pseudo mount is pruned from that local start, and a local
			// mount below the remote one is a start again; no target showed
			// this.
			name: "alternating nesting",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ext4"},
				{MountPoint: "/dev", FSType: "devtmpfs"},
				{MountPoint: "/dev/shm", FSType: "tmpfs"},
				{MountPoint: "/dev/shm/nfs", FSType: "nfs4"},
				{MountPoint: "/dev/shm/nfs/proc", FSType: "proc"},
				{MountPoint: "/dev/shm/nfs/tmp", FSType: "tmpfs"},
				{MountPoint: "/dev/shm/nfs/tmp/x", FSType: "xfs"},
			},
			from:   "/",
			want:   []string{"/dev", "/dev/shm/nfs"},
			starts: []string{"/dev/shm", "/dev/shm/nfs/tmp"},
		},
		{
			// Synthetic: a sibling sharing a name prefix is not below the
			// mount; no target showed this.
			name: "prefix is not a parent",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ext4"},
				{MountPoint: "/mnt/nfs", FSType: "nfs4"},
				{MountPoint: "/mnt/nfs2", FSType: "ext4"},
			},
			from: "/mnt/nfs2",
			want: nil,
		},
		{
			// Synthetic: a tmpfs mounted over an nfs mount hides it, so the
			// path is local; no target showed this.
			name: "overmounted",
			mounts: marked([]mount.MountPoint{
				{MountPoint: "/", FSType: "ext4"},
				{MountPoint: "/data", FSType: "nfs"},
				{MountPoint: "/data", FSType: "tmpfs"},
				{MountPoint: "/share", FSType: "tmpfs"},
				{MountPoint: "/share", FSType: "cifs"},
			}),
			from: "/",
			want: []string{"/share"},
		},
		{
			// Synthetic: fstab entries are not mounted; no target showed this.
			name: "fstab only",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ext4", Unmounted: true},
				{MountPoint: "/net", FSType: "nfs", Unmounted: true},
			},
			from: "/",
			want: nil,
		},
		{
			// Synthetic: a mount point with a space, and one with glob
			// characters, are kept as written; no target showed this.
			name: "space and glob characters",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ext4"},
				{MountPoint: "/mnt/a b", FSType: "smbfs"},
				{MountPoint: "/mnt/a b/c", FSType: "proc"},
				{MountPoint: "/mnt/a/x", FSType: "cifs"},
				{MountPoint: "/mnt/[x]*", FSType: "nfs"},
			},
			from: "/",
			want: []string{"/mnt/[x]*", "/mnt/a b", "/mnt/a/x"},
		},
		{
			// Synthetic: a mount the search reaches with no type cannot be
			// classified; no target showed this.
			name: "no fstype below the start",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ufs"},
				{MountPoint: "/mnt/x", FSType: ""},
			},
			from:      "/",
			wantError: "mounted at /mnt/x",
		},
		{
			// Synthetic: a mount the search never reaches needs no type; no
			// target showed this.
			name: "no fstype elsewhere",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ufs"},
				{MountPoint: "/mnt/x", FSType: ""},
			},
			from: "/etc",
			want: nil,
		},
		{
			// Synthetic: two visible mounts on one path below the start;
			// no target showed this.
			name: "duplicate below the start",
			mounts: []mount.MountPoint{
				{MountPoint: "/", FSType: "ext4"},
				{MountPoint: "/data", FSType: "nfs"},
				{MountPoint: "/data", FSType: "tmpfs"},
			},
			from:      "/",
			wantError: "more than one mount there",
		},
		{
			name:      "relative start",
			mounts:    container,
			from:      "etc",
			wantError: "absolute, clean start path",
		},
		{
			name:      "unclean start",
			mounts:    container,
			from:      "/etc/",
			wantError: "absolute, clean start path",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope, err := mount.LocalSearch(tt.mounts, tt.from)
			if tt.wantError != "" {
				require.ErrorContains(t, err, tt.wantError)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.startNon, scope.StartNonLocal)
			assert.Equal(t, tt.want, scope.Prune)
			assert.Equal(t, tt.starts, scope.Starts)
		})
	}
}

func marked(mounts []mount.MountPoint) []mount.MountPoint {
	mount.MarkOvermounted(mounts)
	return mounts
}

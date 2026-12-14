// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mount_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/mount"
)

var debianPlatform = &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}

func mockConn(t *testing.T, platform *inventory.Platform, toml string) *mock.Connection {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mock.toml")
	require.NoError(t, os.WriteFile(p, []byte(toml), 0o644))
	conn, err := mock.New(0, &inventory.Asset{Platform: platform}, mock.WithPath(p))
	require.NoError(t, err)
	return conn
}

// Measured: testdata/container-mountinfo.toml.
func TestLiveMountsMountinfo(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: debianPlatform}, mock.WithPath("./testdata/container-mountinfo.toml"))
	require.NoError(t, err)
	require.True(t, mount.HasLiveMountTable(conn))

	mounts, err := mount.LiveMounts(conn)
	require.NoError(t, err)

	byPath := map[string][]mount.MountPoint{}
	for _, m := range mounts {
		byPath[m.MountPoint] = append(byPath[m.MountPoint], m)
	}
	// the escaped mount points round-trip
	require.Len(t, byPath["/mnt/sp ace"], 1)
	assert.Equal(t, "tmpfs", byPath["/mnt/sp ace"][0].FSType)
	require.Len(t, byPath["/mnt/remote sp"], 1)
	assert.Equal(t, "fuse.sshfs", byPath["/mnt/remote sp"][0].FSType)
	// the nfs mount under the tmpfs on /mnt/over is hidden by it
	over := byPath["/mnt/over"]
	require.Len(t, over, 2)
	assert.Equal(t, "nfs", over[0].FSType)
	assert.True(t, over[0].Overmounted)
	assert.Equal(t, "tmpfs", over[1].FSType)
	assert.False(t, over[1].Overmounted)

	scope, err := mount.LocalSearch(mounts, "/")
	require.NoError(t, err)
	assert.False(t, scope.StartNonLocal)
	assert.Equal(t, []string{"/dev/mqueue", "/dev/pts", "/mnt/nfs", "/mnt/remote", "/mnt/remote sp", "/proc", "/sys"}, scope.Prune)

	// a local mount over a remote one is local
	scope, err = mount.LocalSearch(mounts, "/mnt/over")
	require.NoError(t, err)
	assert.False(t, scope.StartNonLocal)

	// a start on a remote mount of the live table has no local files
	scope, err = mount.LocalSearch(mounts, "/mnt/remote sp/x")
	require.NoError(t, err)
	assert.True(t, scope.StartNonLocal)
}

// Measured: testdata/ubuntu2704-mountinfo.toml. A local-only search from /
// has to reach the tmpfs on /dev/shm, which sits on the pruned devtmpfs on
// /dev, and the tmpfs mounts below /run; it never enters the nfs mounts.
func TestLiveMountsUbuntu2704(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: debianPlatform}, mock.WithPath("./testdata/ubuntu2704-mountinfo.toml"))
	require.NoError(t, err)
	mounts, err := mount.LiveMounts(conn)
	require.NoError(t, err)

	scope, err := mount.LocalSearch(mounts, "/")
	require.NoError(t, err)
	assert.False(t, scope.StartNonLocal)
	assert.Equal(t, []string{"/dev", "/mnt/nfs3", "/mnt/nfs4", "/proc", "/run/rpc_pipefs", "/sys"}, scope.Prune)
	assert.Equal(t, []string{"/dev/shm"}, scope.Starts)

	scope, err = mount.LocalSearch(mounts, "/dev")
	require.NoError(t, err)
	assert.True(t, scope.StartNonLocal)
	assert.Empty(t, scope.Prune, "nothing pseudo sits on the tmpfs on /dev/shm")
	assert.Equal(t, []string{"/dev/shm"}, scope.Starts)
}

// Synthetic: two mounts on / with neither on top of the other; no target
// showed this. Which one a path shows cannot be told, so the search fails
// instead of picking one.
func TestLiveMountsDuplicateRootFails(t *testing.T) {
	mounts, err := mount.ParseMountinfo(strings.NewReader(
		"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n" +
			"2 0 0:40 / / rw - nfs4 server:/export rw\n" +
			"3 1 0:41 / /proc rw - proc proc rw\n"))
	require.NoError(t, err)
	_, err = mount.LocalSearch(mounts, "/etc")
	assert.ErrorContains(t, err, "more than one mount there")

	// the same duplicate from a table without parents: the later mount wins
	listed := []mount.MountPoint{{MountPoint: "/", FSType: "ext4"}, {MountPoint: "/", FSType: "nfs4"}}
	mount.MarkOvermounted(listed)
	scope, err := mount.LocalSearch(listed, "/etc")
	require.NoError(t, err)
	assert.True(t, scope.StartNonLocal)
}

// Synthetic: malformed tables fail instead of dropping the entry; no target
// showed these.
func TestLiveMountsRejectsUnparsedLines(t *testing.T) {
	_, err := mount.ParseMountinfo(strings.NewReader("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:40 / /mnt rw ext4 /dev/sdb1 rw\n"))
	assert.ErrorContains(t, err, "cannot parse mountinfo line")

	_, err = mount.ParseMountinfo(strings.NewReader("x 0 8:1 / / rw - ext4 /dev/sda1 rw\n"))
	assert.ErrorContains(t, err, "cannot parse mountinfo line")

	_, err = mount.ParseMountinfo(strings.NewReader("\n"))
	assert.ErrorContains(t, err, "no mounts")

	// no procfs: the mount command answers, and a line it cannot parse fails
	conn := mockConn(t, debianPlatform, `[commands."mount"]
stdout = """/dev/sda1 on / type ext4 (rw,relatime)
server:/export on /mnt type nfs4
"""
`)
	_, err = mount.LiveMounts(conn)
	assert.ErrorContains(t, err, "cannot parse mount table line")

	// /proc/mounts is preferred over the mount command and parsed strictly
	conn = mockConn(t, debianPlatform, `[files."/proc/mounts"]
content = """
/dev/sda1 / ext4 rw,relatime 0 0
server:/export /mnt nfs4
"""
`)
	_, err = mount.LiveMounts(conn)
	assert.ErrorContains(t, err, "/proc/mounts")
}

// Measured: macOS 27.2 `mount` (macosMounts) read through the mount command,
// where no procfs exists.
func TestLiveMountsMacOS(t *testing.T) {
	conn := mockConn(t, &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}},
		"[commands.\"mount\"]\nstdout = \"\"\"\n"+macosMounts+"\"\"\"\n")
	mounts, err := mount.LiveMounts(conn)
	require.NoError(t, err)
	scope, err := mount.LocalSearch(mounts, "/")
	require.NoError(t, err)
	assert.Equal(t, []string{"/System/Volumes/Data/home", "/dev"}, scope.Prune)
}

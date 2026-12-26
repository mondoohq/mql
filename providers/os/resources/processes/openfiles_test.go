// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

func TestClassifyFDTarget(t *testing.T) {
	tests := []struct {
		target  string
		path    string
		kind    string
		deleted bool
	}{
		// Measured: fd links of a python 3.13 process, Debian 12 base, Linux
		// 6.18, 2026-12-21
		{"/dev/null", "/dev/null", FDKindFile, false},
		{"/etc", "/etc", FDKindFile, false},
		{"socket:[14865]", "socket:[14865]", FDKindSocket, false},
		{"pipe:[14864]", "pipe:[14864]", FDKindPipe, false},
		{"/memfd:payload (deleted)", "/memfd:payload", FDKindMemfd, false},
		{"/var/tmp/pr3-deleted.txt (deleted)", "/var/tmp/pr3-deleted.txt", FDKindFile, true},
		// Synthetic: anonymous inodes as proc_pid_fd(5) documents them; no
		// target showed one.
		{"anon_inode:[eventfd]", "anon_inode:[eventfd]", FDKindAnonymous, false},
		{"anon_inode:inotify", "anon_inode:inotify", FDKindAnonymous, false},
		// Synthetic: a kind the kernel may add later stays readable.
		{"net:[4026531840]", "net:[4026531840]", FDKindOther, false},
		// Synthetic: "(deleted)" inside a name is not the kernel's suffix.
		{"/tmp/a (deleted) b", "/tmp/a (deleted) b", FDKindFile, false},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			path, kind, deleted := ClassifyFDTarget(tt.target)
			assert.Equal(t, tt.path, path)
			assert.Equal(t, tt.kind, kind)
			assert.Equal(t, tt.deleted, deleted)
		})
	}
}

func readOpenFilesFixture(t *testing.T, name string) map[int64]plugin.TValue[[]OpenFile] {
	t.Helper()
	res, err := parseOpenFilesDump(strings.NewReader(readFixture(t, "openfiles/"+name)))
	require.NoError(t, err)
	return res
}

func requireForbidden(t *testing.T, v plugin.TValue[[]OpenFile]) {
	t.Helper()
	require.Error(t, v.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(v.Error))
	assert.Nil(t, v.Data)
}

func TestClassifyRegionPath(t *testing.T) {
	for _, tt := range []struct {
		target, path, kind string
		deleted            bool
	}{
		// Measured: testdata/openfiles/python3.13.maps and alpine3.20-sleep.maps
		{"/bin/busybox", "/bin/busybox", RegionKindFile, false},
		{"/var/tmp/pr3-deleted.txt (deleted)", "/var/tmp/pr3-deleted.txt", RegionKindFile, true},
		{"/memfd:payload (deleted)", "/memfd:payload", RegionKindMemfd, false},
		{"[heap]", "[heap]", RegionKindKernel, false},
		{"", "", RegionKindAnonymous, false},
		// Measured: /proc/<pid>/maps of a python 3.11 process in debian:12 with a
		// System V segment and anonymous shared memory, Linux 7.0, 2026-12-26
		{"/SYSV0052e2c1 (deleted)", "/SYSV0052e2c1", RegionKindSharedMemory, false},
		{"/dev/zero (deleted)", "/dev/zero", RegionKindSharedMemory, false},
		// Synthetic: the name in the kernel's fs/aio.c, and files with a similar name;
		// no target showed these.
		{"/dev/zero", "/dev/zero", RegionKindFile, false},
		{"/[aio] (deleted)", "/[aio]", RegionKindOther, false},
		{"/SYSVinit (deleted)", "/SYSVinit", RegionKindFile, true},
		{"/dev/shm/app (deleted)", "/dev/shm/app", RegionKindFile, true},
	} {
		t.Run(tt.target, func(t *testing.T) {
			path, kind, deleted := ClassifyRegionPath(tt.target)
			assert.Equal(t, tt.path, path)
			assert.Equal(t, tt.kind, kind)
			assert.Equal(t, tt.deleted, deleted)
		})
	}
}

func TestParseOpenFilesDump(t *testing.T) {
	// Measured: openFilesDumpCommand in an alpine:3.20 (3.20.10, BusyBox)
	// container, run as root without CAP_SYS_PTRACE, 2026-12-21. pid 8 and 9
	// belong to nobody: their fd directories list, but every readlink is
	// refused.
	t.Run("alpine root", func(t *testing.T) {
		res := readOpenFilesFixture(t, "alpine3.20-root.dump")
		assert.Len(t, res, 4)
		assert.Equal(t, []OpenFile{{0, "/dev/null"}, {1, "pipe:[19329]"}, {2, "pipe:[19330]"}}, res[1].Data)
		assert.Equal(t, []OpenFile{{0, "/dev/null"}, {1, "pipe:[19329]"}, {2, "pipe:[19330]"}}, res[7].Data)
		requireForbidden(t, res[8])
		requireForbidden(t, res[9])
	})

	// Measured: the same container, the command run as nobody. The fd
	// directories of root's processes cannot be listed.
	t.Run("alpine nobody", func(t *testing.T) {
		res := readOpenFilesFixture(t, "alpine3.20-nobody.dump")
		assert.Len(t, res, 4)
		requireForbidden(t, res[1])
		requireForbidden(t, res[7])
		assert.Equal(t, []OpenFile{{0, "/dev/null"}, {1, "pipe:[19329]"}, {2, "pipe:[19330]"}, {3, "/etc/hostname"}}, res[8].Data)
		assert.Len(t, res[9].Data, 3)
	})

	// Measured: openFilesDumpCommand in a debian:12 (12.15) container as
	// root and as nobody, 2026-12-21.
	t.Run("debian", func(t *testing.T) {
		res := readOpenFilesFixture(t, "debian12-root.dump")
		assert.Len(t, res, 4)
		assert.Equal(t, OpenFile{3, "/usr/lib/os-release"}, res[6].Data[3])
		requireForbidden(t, res[8])

		res = readOpenFilesFixture(t, "debian12-nobody.dump")
		assert.Len(t, res, 4)
		requireForbidden(t, res[1])
		assert.Len(t, res[8].Data, 4)
	})

	// Measured: openFilesDumpCommand locally (dash, Linux 6.18), the record
	// of one python 3.13 process holding a memfd, a deleted file, a pipe, a
	// socket and a directory, 2026-12-21. The record was cut from the full
	// dump, and the scratch directory in its paths renamed.
	t.Run("local", func(t *testing.T) {
		res := readOpenFilesFixture(t, "python3.13-holder.dump")
		files := res[10493].Data
		require.Len(t, files, 12)
		assert.Equal(t, OpenFile{10, "socket:[14865]"}, files[2])
		assert.Equal(t, OpenFile{3, "/memfd:payload (deleted)"}, files[5])
	})

	// Synthetic: no processes, and a process with no open file.
	t.Run("empty", func(t *testing.T) {
		res, err := parseOpenFilesDump(strings.NewReader(""))
		require.NoError(t, err)
		assert.Empty(t, res)

		res, err = parseOpenFilesDump(strings.NewReader("P5\x00"))
		require.NoError(t, err)
		require.Contains(t, res, int64(5))
		assert.NoError(t, res[5].Error)
		assert.Empty(t, res[5].Data)
	})

	// Synthetic: output that is not the dump.
	for name, dump := range map[string]string{
		"cut short":        "P1\x000\x00/dev/null",
		"error message":    "sh: readlink: not found\n",
		"fd before a pid":  "0\x00/dev/null\x00",
		"fd not a number":  "P1\x00x\x00/dev/null\x00",
		"fd without value": "P1\x000\x00",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseOpenFilesDump(strings.NewReader(dump))
			assert.Error(t, err)
		})
	}
}

func TestParseMemoryMap(t *testing.T) {
	// Measured: /proc/7/maps of BusyBox sleep in an alpine:3.20 container,
	// 2026-12-21.
	t.Run("alpine", func(t *testing.T) {
		regions, err := parseMemoryMap(strings.NewReader(readFixture(t, "openfiles/alpine3.20-sleep.maps")))
		require.NoError(t, err)
		require.Len(t, regions, 18)
		assert.Equal(t, MemoryRegion{
			Address: "562727cf0000-562727d8a000", Size: 0x9a000, Permissions: "r-xp",
			Offset: 0x6000, Device: "00:2a", Inode: 1311516, Path: "/bin/busybox",
		}, regions[1])
		assert.Equal(t, "[heap]", regions[5].Path)
		assert.Equal(t, "---p", regions[5].Permissions)
		// anonymous memory: the line ends after the inode
		assert.Equal(t, MemoryRegion{
			Address: "7f744d528000-7f744d52b000", Size: 0x3000, Permissions: "rw-p", Device: "00:00",
		}, regions[15])
		// above the largest int64, so the address stays a string
		assert.Equal(t, MemoryRegion{
			Address: "ffffffffff600000-ffffffffff601000", Size: 0x1000, Permissions: "--xp", Device: "00:00", Path: "[vsyscall]",
		}, regions[17])
	})

	// Measured: /proc/<pid>/maps of the python 3.13 process that mapped a
	// memfd executable and a file it then deleted, Linux 6.18, 2026-12-21.
	t.Run("deleted and memfd", func(t *testing.T) {
		regions, err := parseMemoryMap(strings.NewReader(readFixture(t, "openfiles/python3.13.maps")))
		require.NoError(t, err)
		require.Len(t, regions, 58)
		byPath := map[string]MemoryRegion{}
		for _, r := range regions {
			byPath[r.Path] = r
		}
		memfd := byPath["/memfd:payload (deleted)"]
		assert.Equal(t, "r-xs", memfd.Permissions)
		assert.Equal(t, int64(4096), memfd.Size)
		assert.Equal(t, int64(2070), memfd.Inode)
		assert.Equal(t, "r--s", byPath["/var/tmp/pr3-deleted.txt (deleted)"].Permissions)

		path, kind, deleted := ClassifyRegionPath(memfd.Path)
		assert.Equal(t, "/memfd:payload", path)
		assert.Equal(t, RegionKindMemfd, kind)
		assert.False(t, deleted, "a memfd never had a file")
	})

	// Measured: a kernel thread (kthreadd) has an empty maps file.
	t.Run("kernel thread", func(t *testing.T) {
		regions, err := parseMemoryMap(strings.NewReader(""))
		require.NoError(t, err)
		assert.Empty(t, regions)
	})

	// Synthetic: a path with spaces keeps them.
	t.Run("path with spaces", func(t *testing.T) {
		regions, err := parseMemoryMap(strings.NewReader("7f00-7f10 r--p 00000000 fe:00 12   /opt/my app/lib x.so\n"))
		require.NoError(t, err)
		assert.Equal(t, "/opt/my app/lib x.so", regions[0].Path)
	})

	// Synthetic: lines that are not a memory map.
	for name, line := range map[string]string{
		"too few columns":   "7f00-7f10 r--p 00000000 fe:00\n",
		"no range":          "7f00 r--p 00000000 fe:00 12\n",
		"end before start":  "7f10-7f00 r--p 00000000 fe:00 12\n",
		"bad offset":        "7f00-7f10 r--p zz fe:00 12\n",
		"offset too large":  "7f00-7f10 r--p 8000000000000000 fe:00 12\n",
		"region too large":  "0-8000000000000000 r--p 00000000 fe:00 12\n",
		"bad inode":         "7f00-7f10 r--p 00000000 fe:00 x\n",
		"error from a tool": "cat: can't open '/proc/8/maps': Permission denied\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseMemoryMap(strings.NewReader(line))
			assert.Error(t, err)
		})
	}
}

// Synthetic: a local /proc tree. OpenFiles resolves every fd through the
// filesystem, MemoryMap reads maps, and SharesMountNamespace compares the
// mount namespace links.
func TestLinuxProcManagerFilesLocal(t *testing.T) {
	root := t.TempDir()
	for pid, links := range map[string][]string{
		"1":  {"/memfd:x (deleted)", "socket:[100]"},
		"42": {"/var/log/app.log"},
	} {
		require.NoError(t, os.MkdirAll(root+"/proc/"+pid+"/fd", 0o755))
		require.NoError(t, os.MkdirAll(root+"/proc/"+pid+"/ns", 0o755))
		for i, l := range links {
			require.NoError(t, os.Symlink(l, root+"/proc/"+pid+"/fd/"+string(rune('3'+i))))
		}
	}
	require.NoError(t, os.MkdirAll(root+"/proc/self/ns", 0o755))
	require.NoError(t, os.Symlink("mnt:[1]", root+"/proc/self/ns/mnt"))
	require.NoError(t, os.Symlink("mnt:[1]", root+"/proc/1/ns/mnt"))
	require.NoError(t, os.Symlink("mnt:[2]", root+"/proc/42/ns/mnt"))
	require.NoError(t, os.WriteFile(root+"/proc/42/maps", []byte("7f00-7f10 r-xp 00001000 fe:00 12 /usr/bin/app\n"), 0o644))

	lpm := &LinuxProcManager{conn: &fakeProcConn{fs: afero.NewBasePathFs(afero.NewOsFs(), root)}}

	all, err := lpm.OpenFiles()
	require.NoError(t, err)
	assert.ElementsMatch(t, []OpenFile{{3, "/memfd:x (deleted)"}, {4, "socket:[100]"}}, all[1].Data)
	assert.Equal(t, []OpenFile{{3, "/var/log/app.log"}}, all[42].Data)

	regions, err := lpm.MemoryMap(42)
	require.NoError(t, err)
	assert.Equal(t, []MemoryRegion{{Address: "7f00-7f10", Size: 0x10, Permissions: "r-xp", Offset: 0x1000, Device: "fe:00", Inode: 12, Path: "/usr/bin/app"}}, regions)

	_, err = lpm.MemoryMap(99)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(err))

	shares, err := lpm.SharesMountNamespace(1)
	require.NoError(t, err)
	assert.True(t, shares)
	shares, err = lpm.SharesMountNamespace(42)
	require.NoError(t, err)
	assert.False(t, shares)
}

// mapsConn answers commands like a container: cat of a maps file and the
// namespace readlinks.
type mapsConn struct {
	cmdProcConn
	stderr map[string]string
}

func (c *mapsConn) RunCommand(command string) (*shared.Command, error) {
	cmd, err := c.cmdProcConn.RunCommand(command)
	if msg, ok := c.stderr[command]; ok {
		cmd.Stderr = bytes.NewBufferString(msg)
		cmd.ExitStatus = 1
	}
	return cmd, err
}

func TestLinuxProcManagerFilesByCommand(t *testing.T) {
	lpm := newLinuxProcManager(t)
	conn := &mapsConn{
		cmdProcConn: cmdProcConn{fakeProcConn: *lpm.conn.(*fakeProcConn), outputs: map[string]string{
			openFilesDumpCommand: readFixture(t, "openfiles/alpine3.20-root.dump"),
			"cat /proc/7/maps":   readFixture(t, "openfiles/alpine3.20-sleep.maps"),
			"cat /proc/8/maps":   "",
			"cat /proc/50/maps":  "",
			// Measured: the two readlinks in the alpine container; the
			// second is refused for nobody's process and prints nothing.
			"readlink /proc/$$/ns/mnt; readlink /proc/7/ns/mnt": "mnt:[4026532301]\nmnt:[4026532301]\n",
			"readlink /proc/$$/ns/mnt; readlink /proc/8/ns/mnt": "mnt:[4026532301]\n",
		}},
		stderr: map[string]string{
			// Measured: BusyBox cat on nobody's process, as root without
			// CAP_SYS_PTRACE, in the alpine:3.20 container.
			"cat /proc/8/maps": "cat: can't open '/proc/8/maps': Permission denied\n",
			// Synthetic: a process that exited.
			"cat /proc/50/maps": "cat: can't open '/proc/50/maps': No such file or directory\n",
		},
	}
	lpm.conn = conn

	all, err := lpm.OpenFiles()
	require.NoError(t, err)
	assert.Len(t, all[1].Data, 3)
	requireForbidden(t, all[8])

	regions, err := lpm.MemoryMap(7)
	require.NoError(t, err)
	assert.Len(t, regions, 18)

	_, err = lpm.MemoryMap(8)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	_, err = lpm.MemoryMap(50)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(err))

	shares, err := lpm.SharesMountNamespace(7)
	require.NoError(t, err)
	assert.True(t, shares)
	_, err = lpm.SharesMountNamespace(8)
	assert.Error(t, err)

	// over a container, nothing is read file by file
	assert.Equal(t, []string{
		openFilesDumpCommand,
		"cat /proc/7/maps", "cat /proc/8/maps", "cat /proc/50/maps",
		"readlink /proc/$$/ns/mnt; readlink /proc/7/ns/mnt",
		"readlink /proc/$$/ns/mnt; readlink /proc/8/ns/mnt",
	}, conn.commands)
}

// Synthetic: ps-based systems other than Linux have no /proc to read.
func TestUnixProcessManagerFilesUnsupported(t *testing.T) {
	upm := &UnixProcessManager{conn: &fakeProcConn{}, platform: &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}}
	_, err := upm.OpenFiles()
	assert.True(t, errors.Is(err, errors.ErrUnsupported))
	_, err = upm.MemoryMap(1)
	assert.True(t, errors.Is(err, errors.ErrUnsupported))
	_, err = upm.SharesMountNamespace(1)
	assert.True(t, errors.Is(err, errors.ErrUnsupported))
}

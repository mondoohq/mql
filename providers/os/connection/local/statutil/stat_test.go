// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package statutil

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

func TestLinuxStatCmd(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/linux.toml")
	p, err := mock.New(0, &inventory.Asset{}, mock.WithPath(filepath))
	require.NoError(t, err)

	statHelper := New(p)

	// get file stats
	fi, err := statHelper.Stat("/etc/ssh/sshd_config")
	require.NoError(t, err)

	assert.Equal(t, int64(4317), fi.Size())
	assert.Equal(t, false, fi.IsDir())
	assert.Equal(t, os.FileMode(0x180), fi.Mode())
	assert.Equal(t, time.Unix(1590418792, 0), fi.ModTime())
	require.NoError(t, err)
	mode := fi.Mode()
	assert.Zero(t, mode&fs.ModeSetuid)
	assert.Equal(t, "sshd_config", fi.Name())

	fi, err = statHelper.Stat("/usr/bin/su")
	require.NoError(t, err)
	mode = fi.Mode()
	assert.NotZero(t, mode&fs.ModeSetuid)
	assert.Zero(t, mode&fs.ModeSetgid)
}

// The file type comes from the S_IFMT bits of the raw st_mode, so a wrong
// constant reads a special file as a regular one.
func TestLinuxStatCmdSpecialFiles(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/linux.toml")
	p, err := mock.New(0, &inventory.Asset{}, mock.WithPath(filepath))
	require.NoError(t, err)

	statHelper := New(p)

	tests := []struct {
		path string
		want string
	}{
		{"/srv/fifo", "prw-r--r--"},
		{"/dev/null", "Dcrw-rw-rw-"},
		{"/dev/loop0", "Drw-rw----"},
		{"/run/systemd/notify", "Srwxrwxrwx"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			fi, err := statHelper.Stat(tc.path)
			require.NoError(t, err)
			assert.False(t, fi.Mode().IsRegular())
			assert.Equal(t, tc.want, fi.Mode().String())
		})
	}
}

func TestOpenbsdStatCmd(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/openbsd.toml")
	p, err := mock.New(0, &inventory.Asset{}, mock.WithPath(filepath))
	require.NoError(t, err)

	statHelper := New(p)

	// get file stats
	fi, err := statHelper.Stat("/etc/ssh/sshd_config")
	require.NoError(t, err)

	assert.Equal(t, int64(2259), fi.Size())
	assert.Equal(t, false, fi.IsDir())
	assert.Equal(t, "-rw-r--r--", fi.Mode().String())
	assert.Equal(t, time.Unix(1591446696, 0), fi.ModTime())
	assert.Equal(t, int64(0), fi.Sys().(*shared.FileInfo).Uid)
	assert.Equal(t, int64(0), fi.Sys().(*shared.FileInfo).Gid)
	assert.Equal(t, "sshd_config", fi.Name())
}

func TestAixStatCmd(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/aix.toml")
	p, err := mock.New(0, &inventory.Asset{}, mock.WithPath(filepath))
	require.NoError(t, err)

	statHelper := New(p)

	// get file stats
	fi, err := statHelper.Stat("/etc/ssh/sshd_config")
	require.NoError(t, err)

	assert.Equal(t, int64(3392), fi.Size())
	assert.Equal(t, false, fi.IsDir())
	assert.Equal(t, "-rw-r--r--", fi.Mode().String())
	assert.Equal(t, time.Unix(1700329321, 0), fi.ModTime())
	assert.Equal(t, int64(0), fi.Sys().(*shared.FileInfo).Uid)
	assert.Equal(t, int64(0), fi.Sys().(*shared.FileInfo).Gid)
	assert.Equal(t, "sshd_config", fi.Name())
}

func TestToFileMode(t *testing.T) {
	t.Run("directory and setgid", func(t *testing.T) {
		m := toFileMode(0o040000 | 0o002000 | 0o755)
		assert.True(t, m.IsDir())
		assert.True(t, (m&fs.ModeSetgid) > 0)
		assert.False(t, (m&fs.ModeSetuid) > 0)
		assert.False(t, (m&fs.ModeSticky) > 0)
		assert.Equal(t, fs.FileMode(0o755), (m & 0o777))
	})

	t.Run("directory and setuid", func(t *testing.T) {
		m := toFileMode(0o040000 | 0o004000 | 0o755)
		assert.True(t, m.IsDir())
		assert.False(t, (m&fs.ModeSetgid) > 0)
		assert.True(t, (m&fs.ModeSetuid) > 0)
		assert.False(t, (m&fs.ModeSticky) > 0)
		assert.Equal(t, fs.FileMode(0o755), (m & 0o777))
	})

	t.Run("directory and setuid and sticky", func(t *testing.T) {
		m := toFileMode(0o040000 | 0o004000 | 0o001000 | 0o755)
		assert.True(t, m.IsDir())
		assert.False(t, (m&fs.ModeSetgid) > 0)
		assert.True(t, (m&fs.ModeSetuid) > 0)
		assert.True(t, (m&fs.ModeSticky) > 0)
		assert.Equal(t, fs.FileMode(0o755), (m & 0o777))
	})

	t.Run("file and setuid", func(t *testing.T) {
		m := toFileMode(0o170000 | 0o100000 | 0o004000 | 0o755)
		assert.False(t, m.IsDir())
		assert.False(t, (m&fs.ModeSetgid) > 0)
		assert.True(t, (m&fs.ModeSetuid) > 0)
		assert.False(t, (m&fs.ModeSticky) > 0)
		assert.Equal(t, fs.FileMode(0o755), (m & 0o777))
	})

	t.Run("file and setuid and setgid", func(t *testing.T) {
		m := toFileMode(0o170000 | 0o100000 | 0o004000 | 0o002000 | 0o755)
		assert.False(t, m.IsDir())
		assert.True(t, (m&fs.ModeSetgid) > 0)
		assert.True(t, (m&fs.ModeSetuid) > 0)
		assert.False(t, (m&fs.ModeSticky) > 0)
		assert.Equal(t, fs.FileMode(0o755), (m & 0o777))
	})
}

// fixedStatRunner answers uname -s with a fixed OS and every other command
// (the stat script) with a fixed line of stat output.
type fixedStatRunner struct {
	uname string
	stat  string
}

func (r fixedStatRunner) RunCommand(command string) (*shared.Command, error) {
	out := r.stat
	if strings.HasSuffix(command, "uname -s") {
		out = r.uname
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
}

func TestStatNameIsNotShellQuoted(t *testing.T) {
	// The command quotes a path with a space or quote in it. The name of the
	// returned FileInfo is the plain base name, otherwise a directory listing
	// built from Stat reports entries that do not exist.
	tests := []struct {
		uname string
		stat  string
	}{
		// Ubuntu 24.04, `stat -L -c` on a directory named " lead skill"
		{"Linux", "0.4096.41ed.1000.1000.1790912768.1790911470.2049.?\n"},
		{"FreeBSD", "0:512:40755:1000:1000:1790912768:1790911470\n"},
	}
	for _, tc := range tests {
		for _, name := range []string{"/home/ubuntu/.claude/skills/ lead skill", "/srv/it's here"} {
			fi, err := New(fixedStatRunner{uname: tc.uname, stat: tc.stat}).Stat(name)
			require.NoError(t, err, tc.uname)
			assert.Equal(t, filepath.Base(name), fi.Name(), tc.uname)
		}
	}
}

// dirStatRunner answers uname and the batch stat of a directory with what
// alpine:3.22 prints for /t holding a file with a space, a file starting with
// a dash, a link, a dangling link and a subdirectory ("gone" was asked for
// and vanished).
type dirStatRunner struct {
	uname    string
	commands []string
}

func (r *dirStatRunner) RunCommand(command string) (*shared.Command, error) {
	r.commands = append(r.commands, command)
	out := ""
	switch {
	case command == "uname -s":
		out = r.uname + "\n"
	case strings.HasPrefix(command, linuxStatDirScript):
		out = "0.0.81a4.0.0.1792025285.1792025285.2049.C/a b\n" +
			"0.0.81a4.0.0.1792025285.1792025285.2049.C/-dash\n" +
			"1.0.81a4.0.0.1792025285.1792025285.2049.C/lnk\n" +
			"1.7.a1ff.0.0.1792025285.1792025285.2049.C/dangling\n" +
			"0.4096.41ed.1000.1000.1792025285.1792025285.2049.C/sub\n"
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
}

func TestStatDir(t *testing.T) {
	r := &dirStatRunner{uname: "Linux"}
	infos, ok := New(r).StatDir("/t", []string{"a b", "-dash", "lnk", "dangling", "sub", "gone"})
	require.True(t, ok)
	assert.Len(t, infos, 5, "gone is left out")

	assert.Equal(t, "a b", infos["a b"].Name())
	assert.Equal(t, os.FileMode(0o644), infos["a b"].Mode())
	assert.Equal(t, os.FileMode(0o644)|fs.ModeSymlink, infos["lnk"].Mode(), "a link reports its target's mode")
	assert.True(t, infos["dangling"].Mode()&fs.ModeSymlink != 0)
	assert.True(t, infos["sub"].IsDir())
	assert.Equal(t, int64(1000), infos["sub"].Sys().(*shared.FileInfo).Uid)

	// one command for the directory, after the dialect is known
	require.Len(t, r.commands, 2)
	assert.Contains(t, r.commands[1], `_ /t 'a b' -dash lnk dangling sub gone`)
}

// Only the Linux stat format can be batched; elsewhere each entry is stat'ed.
func TestStatDirOnlyOnLinux(t *testing.T) {
	_, ok := New(&dirStatRunner{uname: "FreeBSD"}).StatDir("/t", []string{"a"})
	assert.False(t, ok)
	_, ok = New(&dirStatRunner{uname: "AIX"}).StatDir("/t", []string{"a"})
	assert.False(t, ok)
}

func TestToFileModeFileTypes(t *testing.T) {
	// %f of GNU stat for a FIFO, a socket, a symlink and a regular file, 0600
	assert.Equal(t, fs.ModeNamedPipe, toFileMode(0x1180).Type())
	assert.Equal(t, fs.ModeSocket, toFileMode(0xc180).Type())
	assert.Equal(t, fs.ModeSymlink, toFileMode(0xa180).Type())
	assert.True(t, toFileMode(0x8180).IsRegular())
}

// Stat follows a symlink the way os.Stat does, so a dangling one does not
// exist; Lstat still reports it as the link. The script falls back to stat
// without -L only for a link it cannot follow, and that is the one case it
// prints the symlink file type.
func TestStatDanglingSymlink(t *testing.T) {
	tests := []struct {
		name  string
		uname string
		path  string
		out   string
		size  int64
	}{
		{
			// Measured: SLES 16.1 (EC2), 2026-12-05, linuxStatScript under sudo.
			// /usr/lib/sysctl.d/99-sysctl.conf -> ../../../etc/sysctl.conf, which
			// 16.x does not ship.
			// The device field (2049) is synthetic: the capture predates %d.
			name:  "linux",
			uname: "Linux",
			path:  "/usr/lib/sysctl.d/99-sysctl.conf",
			out:   "1.24.a1ff.0.0.1796488080.1787130163.2049.system_u:object_r:lib_t:s0\n",
			size:  24,
		},
		{
			// Synthetic: bsdStatScript's fallback for a dangling link; no target showed this.
			name:  "freebsd",
			uname: "FreeBSD",
			path:  "/etc/dangling",
			out:   "1:7:120755:0:0:1796488080:1787130163\n",
			size:  7,
		},
		{
			// Synthetic: the AIX perl lstat fallback for a dangling link; no target showed this.
			name:  "aix",
			uname: "AIX",
			path:  "/etc/dangling",
			out:   "1:0120777:root:0:system:0:7:1700329321",
			size:  7,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := New(fixedStatRunner{uname: tc.uname, stat: tc.out})

			_, err := h.Stat(tc.path)
			require.Error(t, err)
			assert.True(t, errors.Is(err, fs.ErrNotExist))
			assert.True(t, os.IsNotExist(err))

			fi, err := h.Lstat(tc.path)
			require.NoError(t, err)
			assert.NotZero(t, fi.Mode()&fs.ModeSymlink)
			assert.Equal(t, tc.size, fi.Size())
		})
	}
}

// A symlink whose target exists is stat'ed through, keeping the symlink bit.
func TestStatResolvedSymlink(t *testing.T) {
	// Measured: SLES 16.1 (EC2), 2026-12-05, linuxStatScript under sudo.
	// /etc/os-release -> ../usr/lib/os-release, 733 bytes.
	// The device field (2049) is synthetic: the capture predates %d.
	h := New(fixedStatRunner{uname: "Linux", stat: "1.733.81a4.0.0.1796488084.1792501099.2049.system_u:object_r:lib_t:s0\n"})
	for _, stat := range []func(string) (os.FileInfo, error){h.Stat, h.Lstat} {
		fi, err := stat("/etc/os-release")
		require.NoError(t, err)
		assert.Equal(t, int64(733), fi.Size())
		assert.Equal(t, os.FileMode(0o644)|fs.ModeSymlink, fi.Mode())
	}
}

// A missing file is reported as os.Stat reports it, naming the path, so an
// error that reaches the user over SSH --sudo says which file is missing.
func TestStatMissingFileNamesPath(t *testing.T) {
	// Synthetic: each dialect's script prints nothing for a missing path.
	for _, uname := range []string{"Linux", "FreeBSD", "AIX"} {
		_, err := New(fixedStatRunner{uname: uname, stat: ""}).Stat("/boot/grub2/grub.cfg")
		require.Error(t, err, uname)
		assert.True(t, errors.Is(err, fs.ErrNotExist), uname)
		var pathErr *fs.PathError
		require.True(t, errors.As(err, &pathErr), uname)
		assert.Equal(t, "stat", pathErr.Op, uname)
		assert.Equal(t, "/boot/grub2/grub.cfg", pathErr.Path, uname)
	}
}

// The device ID lets a file search stay on one filesystem (files.find with
// xdev: false) where the target is only reachable through commands.
func TestStatReportsDevice(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		out    string
		device uint64
	}{
		{
			// Measured: registry.suse.com/bci/bci-micro:16.0 container, 2026-12-05,
			// linuxStatScript through docker exec. The overlay root.
			name:   "overlay root",
			path:   "/etc",
			out:    "0.4096.41ed.0.0.1796497777.1796497776.178.?\n",
			device: 178,
		},
		{
			// Measured: same container. Docker bind-mounts /etc/hosts.
			name:   "bind mount",
			path:   "/etc/hosts",
			out:    "0.172.81a4.0.0.1796497777.1796497777.65025.?\n",
			device: 65025,
		},
		{
			// Synthetic: an MLS context holds a dot; no target showed this.
			name:   "mls context",
			path:   "/home/user/.bashrc",
			out:    "0.18.81a4.1000.1000.1796497777.1796497777.64768.unconfined_u:object_r:user_home_t:s0:c0.c1023\n",
			device: 64768,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fi, err := New(fixedStatRunner{uname: "Linux", stat: tc.out}).Stat(tc.path)
			require.NoError(t, err)
			device, ok := fi.Sys().(*shared.FileInfo).DeviceID()
			require.True(t, ok)
			assert.Equal(t, tc.device, device)
		})
	}
}

// scriptedStatRunner answers the Linux stat script per path, from what
// alpine:3.22 prints, and counts the commands run. A path in fail makes the
// command fail to run, once.
type scriptedStatRunner struct {
	stats    map[string]string
	fail     map[string]bool
	commands int
}

func (r *scriptedStatRunner) RunCommand(command string) (*shared.Command, error) {
	if command == "uname -s" {
		return &shared.Command{Command: command, Stdout: bytes.NewBufferString("Linux\n"), Stderr: &bytes.Buffer{}}, nil
	}
	r.commands++
	if strings.HasPrefix(command, linuxStatDirScript) {
		out := "0.0.81a4.0.0.1792025285.1792025285.2049.C/a b\n" +
			"1.7.a1ff.0.0.1792025285.1792025285.2049.C/dangling\n"
		return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
	}
	path := command[strings.LastIndex(command, " ")+1:]
	if r.fail[path] {
		delete(r.fail, path)
		return nil, errors.New("exec failed")
	}
	res := &shared.Command{Command: command, Stdout: bytes.NewBufferString(r.stats[path]), Stderr: &bytes.Buffer{}}
	if r.stats[path] == "" {
		res.ExitStatus = 1
	}
	return res, nil
}

const alpineFileStat = "0.3.81a4.0.0.1700000000.1700000000.2049.?\n"

func TestNewCachedStatsEachPathOnce(t *testing.T) {
	// Synthetic: a file that exists and one that does not are each stat'ed
	// once, however often Stat and Lstat ask.
	r := &scriptedStatRunner{stats: map[string]string{"/etc/present": alpineFileStat}}
	s := NewCached(r)
	for range 3 {
		fi, err := s.Stat("/etc/present")
		require.NoError(t, err)
		assert.Equal(t, int64(3), fi.Size())
		_, err = s.Lstat("/etc/present")
		require.NoError(t, err)
		_, err = s.Stat("/etc/absent")
		assert.True(t, errors.Is(err, fs.ErrNotExist))
		assert.True(t, os.IsNotExist(err))
	}
	assert.Equal(t, 2, r.commands)

	// without the cache, every call is a command
	r = &scriptedStatRunner{stats: map[string]string{"/etc/present": alpineFileStat}}
	s = New(r)
	for range 3 {
		_, _ = s.Stat("/etc/present")
		_, _ = s.Stat("/etc/absent")
	}
	assert.Equal(t, 6, r.commands)
}

func TestNewCachedSkipsFailedCommandsAndVolatilePaths(t *testing.T) {
	// Synthetic: a command that failed to run says nothing about the file, and
	// /proc changes during a scan, so neither answer is kept.
	r := &scriptedStatRunner{
		stats: map[string]string{"/etc/present": alpineFileStat, "/proc/1/status": alpineFileStat},
		fail:  map[string]bool{"/etc/present": true},
	}
	s := NewCached(r)

	_, err := s.Stat("/etc/present")
	assert.Error(t, err)
	fi, err := s.Stat("/etc/present")
	require.NoError(t, err, "the failed command was not kept")
	assert.Equal(t, int64(3), fi.Size())

	_, err = s.Stat("/proc/1/status")
	require.NoError(t, err)
	_, err = s.Stat("/proc/1/status")
	require.NoError(t, err)
	assert.Equal(t, 4, r.commands)
}

func TestNewCachedKeepsStatDirEntries(t *testing.T) {
	// Synthetic: entries of a batch directory stat are answered without
	// another command, a dangling link as Stat and Lstat each see it.
	r := &scriptedStatRunner{}
	s := NewCached(r)
	_, ok := s.StatDir("/t", []string{"a b", "dangling"})
	require.True(t, ok)

	fi, err := s.Stat("/t/a b")
	require.NoError(t, err)
	assert.Equal(t, "a b", fi.Name())
	_, err = s.Stat("/t/dangling")
	assert.True(t, os.IsNotExist(err))
	fi, err = s.Lstat("/t/dangling")
	require.NoError(t, err)
	assert.True(t, fi.Mode()&fs.ModeSymlink != 0)
	assert.Equal(t, 1, r.commands)
}

func TestIsVolatilePath(t *testing.T) {
	assert.True(t, IsVolatilePath("/proc"))
	assert.True(t, IsVolatilePath("/proc/71/fd/6"))
	assert.True(t, IsVolatilePath("/sys/class/net"))
	assert.True(t, IsVolatilePath("/dev/null"))
	assert.False(t, IsVolatilePath("/devops/config.yaml"))
	assert.False(t, IsVolatilePath("/system/app"))
	assert.False(t, IsVolatilePath("/etc/passwd"))
}

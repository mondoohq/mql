// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// OpenFile is one open file descriptor of a process, with its target as the
// kernel names it in /proc/<pid>/fd: a path, "socket:[<inode>]",
// "pipe:[<inode>]", "anon_inode:<kind>" or "/memfd:<name> (deleted)".
type OpenFile struct {
	FD     int64
	Target string
}

// MemoryRegion is one line of /proc/<pid>/maps.
type MemoryRegion struct {
	// Address is the range as the kernel prints it, start-end in hex. It
	// stays a string: the vsyscall page lies above the largest int64.
	Address     string
	Size        int64
	Permissions string
	Offset      int64
	Device      string
	Inode       int64
	// Path is empty for an anonymous region, and a pseudo path such as
	// [heap], [stack] or [vdso] for the kernel's own.
	Path string
}

// ProcessFileReader is a process manager that reads the open files and the
// memory maps of processes. Either method returns errors.ErrUnsupported where
// the system has no /proc to read them from.
type ProcessFileReader interface {
	// OpenFiles reads the open files of every process once, keyed by pid. A
	// process whose descriptors could not be resolved has an error.
	OpenFiles() (map[int64]plugin.TValue[[]OpenFile], error)
	// MemoryMap reads the memory map of one process.
	MemoryMap(pid int64) ([]MemoryRegion, error)
	// SharesMountNamespace reports whether a process sees the same files
	// under a path as the scan does. A process in a container on the scanned
	// host does not: its /usr/bin/python is another file than the host's.
	SharesMountNamespace(pid int64) (bool, error)
}

// FD target kinds.
const (
	FDKindFile      = "file"
	FDKindSocket    = "socket"
	FDKindPipe      = "pipe"
	FDKindAnonymous = "anonymous"
	FDKindMemfd     = "memfd"
	FDKindOther     = "other"
)

// deletedSuffix is what the kernel appends to the path of a file that was
// unlinked while it was open or mapped.
const deletedSuffix = " (deleted)"

// ClassifyFDTarget splits an fd link target into its path, its kind and
// whether the file was deleted. A memfd is anonymous memory with a name that
// a process can execute, which the kernel shows as "/memfd:<name> (deleted)";
// its path is returned as the kernel shows it, without the suffix, and it does
// not count as deleted, because it never had a file.
func ClassifyFDTarget(target string) (path string, kind string, deleted bool) {
	path, deleted = strings.CutSuffix(target, deletedSuffix)
	switch {
	case strings.HasPrefix(path, "/memfd:"):
		return path, FDKindMemfd, false
	case strings.HasPrefix(path, "/"):
		return path, FDKindFile, deleted
	case strings.HasPrefix(target, "socket:["):
		return target, FDKindSocket, false
	case strings.HasPrefix(target, "pipe:["):
		return target, FDKindPipe, false
	case strings.HasPrefix(target, "anon_inode:"):
		return target, FDKindAnonymous, false
	default:
		return target, FDKindOther, false
	}
}

// Kinds of memory regions.
const (
	RegionKindFile         = "file"
	RegionKindMemfd        = "memfd"
	RegionKindSharedMemory = "sharedMemory"
	RegionKindAnonymous    = "anonymous"
	RegionKindKernel       = "kernel"
	RegionKindOther        = "other"
)

// ClassifyRegionPath splits the path of a memory region into the path, the kind
// of the region and whether the mapped file was deleted. The kernel backs shared
// memory with files on an internal tmpfs that are never linked, so it shows them
// as deleted: "/SYSV<key>" for System V segments and "/dev/zero" for anonymous
// shared memory. They are no deleted files. A real /dev/zero has no suffix.
func ClassifyRegionPath(target string) (path string, kind string, deleted bool) {
	path, deleted = strings.CutSuffix(target, deletedSuffix)
	switch {
	case path == "":
		return path, RegionKindAnonymous, false
	case strings.HasPrefix(target, "["):
		return target, RegionKindKernel, false
	case !strings.HasPrefix(path, "/"):
		return target, RegionKindOther, false
	case strings.HasPrefix(path, "/memfd:"):
		return path, RegionKindMemfd, false
	case deleted && (path == "/dev/zero" || isSysVSegment(path)):
		return path, RegionKindSharedMemory, false
	case deleted && (path == "/[aio]" || path == "/anon_hugepage"):
		return path, RegionKindOther, false
	default:
		return path, RegionKindFile, deleted
	}
}

// isSysVSegment reports whether path is /SYSV and the key in 8 hex digits.
func isSysVSegment(path string) bool {
	key, ok := strings.CutPrefix(path, "/SYSV")
	if !ok || len(key) != 8 {
		return false
	}
	_, err := strconv.ParseUint(key, 16, 32)
	return err == nil
}

// fdsUnreadable is the error of a process whose descriptors cannot be
// resolved: another user's process without root, or any process in a
// container without CAP_SYS_PTRACE.
func fdsUnreadable(pid int64, err error) error {
	if err == nil {
		err = os.ErrPermission
	}
	return llx.Forbidden(fmt.Errorf("cannot read the open files of process %d: %w", pid, err))
}

// openFilesDumpCommand lists the open file descriptors of every process in
// one command. For each process it prints "P<pid>\0", then "<fd>\0<target>\0"
// per descriptor; the target is empty when readlink refuses a link that still
// exists. A process whose fd directory cannot be listed prints "U<pid>\0"
// instead. A descriptor or a process that is gone by the time it is read is
// left out. POSIX sh and readlink, so it runs on BusyBox; the shell skips
// itself ($$).
const openFilesDumpCommand = `cd /proc || exit 3; ` +
	`for d in [0-9]*; do ` +
	`[ "$d" = "$$" ] && continue; [ -d "$d" ] || continue; ` +
	`if ! ls "$d/fd" >/dev/null 2>&1; then [ -d "$d" ] && printf 'U%s\0' "$d"; continue; fi; ` +
	`printf 'P%s\0' "$d"; ` +
	`for f in "$d"/fd/*; do ` +
	`[ -L "$f" ] || continue; ` +
	`t=$(readlink "$f" 2>/dev/null) || { [ -L "$f" ] || continue; t=; }; ` +
	`printf '%s\0%s\0' "${f##*/}" "$t"; ` +
	`done; done`

// parseOpenFilesDump reads the output of openFilesDumpCommand. A process with
// a descriptor whose target is empty could not be resolved as a whole: the
// kernel allows reading all of a process's fd links or none of them.
func parseOpenFilesDump(r io.Reader) (map[int64]plugin.TValue[[]OpenFile], error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	res := map[int64]plugin.TValue[[]OpenFile]{}
	if len(data) == 0 {
		return res, nil
	}
	fields := strings.Split(string(data), "\x00")
	if fields[len(fields)-1] != "" {
		return nil, errors.New("incomplete open files dump")
	}
	fields = fields[:len(fields)-1]

	pid := int64(-1)
	var files []OpenFile
	unresolved := false
	flush := func() {
		if pid < 0 {
			return
		}
		if unresolved {
			res[pid] = plugin.TValue[[]OpenFile]{Error: fdsUnreadable(pid, nil), State: plugin.StateIsSet}
		} else {
			res[pid] = plugin.TValue[[]OpenFile]{Data: files, State: plugin.StateIsSet}
		}
	}
	for i := 0; i < len(fields); {
		f := fields[i]
		if rest, ok := strings.CutPrefix(f, "P"); ok {
			if p, err := strconv.ParseInt(rest, 10, 64); err == nil {
				flush()
				pid, files, unresolved = p, []OpenFile{}, false
				i++
				continue
			}
		}
		if rest, ok := strings.CutPrefix(f, "U"); ok {
			if p, err := strconv.ParseInt(rest, 10, 64); err == nil {
				flush()
				pid = -1
				res[p] = plugin.TValue[[]OpenFile]{Error: fdsUnreadable(p, nil), State: plugin.StateIsSet}
				i++
				continue
			}
		}
		if pid < 0 || i+1 >= len(fields) {
			return nil, errors.New("malformed open files dump")
		}
		fd, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("malformed fd in open files dump: %w", err)
		}
		target := fields[i+1]
		if target == "" {
			unresolved = true
		} else {
			files = append(files, OpenFile{FD: fd, Target: target})
		}
		i += 2
	}
	flush()
	return res, nil
}

// parseMemoryMap parses /proc/<pid>/maps (proc_pid_maps(5)): address, perms,
// offset, dev and inode, then the path, which can hold spaces and is empty for
// an anonymous region.
func parseMemoryMap(r io.Reader) ([]MemoryRegion, error) {
	res := []MemoryRegion{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		var cols [5]string
		rest := line
		for i := range cols {
			rest = strings.TrimLeft(rest, " ")
			end := strings.IndexByte(rest, ' ')
			if end < 0 {
				if i < 4 {
					return nil, fmt.Errorf("malformed memory map line %q", line)
				}
				end = len(rest)
			}
			cols[i], rest = rest[:end], rest[end:]
		}
		startHex, endHex, ok := strings.Cut(cols[0], "-")
		if !ok {
			return nil, fmt.Errorf("malformed memory map address %q", cols[0])
		}
		start, err := strconv.ParseUint(startHex, 16, 64)
		if err != nil {
			return nil, fmt.Errorf("malformed memory map address %q", cols[0])
		}
		endAddr, err := strconv.ParseUint(endHex, 16, 64)
		if err != nil || endAddr < start || endAddr-start > math.MaxInt64 {
			return nil, fmt.Errorf("malformed memory map address %q", cols[0])
		}
		offset, err := strconv.ParseUint(cols[2], 16, 63) // has to fit an int64
		if err != nil {
			return nil, fmt.Errorf("malformed memory map offset %q", cols[2])
		}
		inode, err := strconv.ParseInt(cols[4], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("malformed memory map inode %q", cols[4])
		}
		res = append(res, MemoryRegion{
			Address:     cols[0],
			Size:        int64(endAddr - start),
			Permissions: cols[1],
			Offset:      int64(offset),
			Device:      cols[3],
			Inode:       inode,
			Path:        strings.TrimLeft(rest, " "),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

// memoryMapPath is the maps file of a process.
func memoryMapPath(pid int64) string {
	return filepath.Join("/proc", strconv.FormatInt(pid, 10), "maps")
}

// OpenFiles reads the open files of every process. Over a connection that
// reads /proc with commands it does so in one command; otherwise it resolves
// each descriptor through the filesystem.
func (lpm *LinuxProcManager) OpenFiles() (map[int64]plugin.TValue[[]OpenFile], error) {
	if lpm.readsProcByCommand() {
		return lpm.dumpOpenFiles()
	}

	connFs := lpm.conn.FileSystem()
	lr, ok := connFs.(afero.LinkReader)
	if !ok {
		return nil, errors.New("filesystem does not support readlink")
	}
	f, err := connFs.Open("/proc")
	if err != nil {
		return nil, fmt.Errorf("failed to access /proc: %w", err)
	}
	defer f.Close()
	dirs, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}

	res := map[int64]plugin.TValue[[]OpenFile]{}
	for _, dir := range dirs {
		pid, err := strconv.ParseInt(dir, 10, 64)
		if err != nil {
			continue
		}
		files, err := readOpenFiles(connFs, lr, pid)
		if err != nil {
			if processVanished(err) {
				continue
			}
			if errors.Is(err, os.ErrPermission) {
				err = fdsUnreadable(pid, err)
			}
			res[pid] = plugin.TValue[[]OpenFile]{Error: err, State: plugin.StateIsSet}
			continue
		}
		res[pid] = plugin.TValue[[]OpenFile]{Data: files, State: plugin.StateIsSet}
	}
	return res, nil
}

// readOpenFiles reads the open files of one process from its fd directory.
// A descriptor closed while it is read is left out.
func readOpenFiles(connFs afero.Fs, lr afero.LinkReader, pid int64) ([]OpenFile, error) {
	fdDirPath := filepath.Join("/proc", strconv.FormatInt(pid, 10), "fd")
	fdDir, err := connFs.Open(fdDirPath)
	if err != nil {
		return nil, err
	}
	defer fdDir.Close()
	names, err := fdDir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}

	res := []OpenFile{}
	for _, name := range names {
		fd, err := strconv.ParseInt(name, 10, 64)
		if err != nil {
			continue
		}
		target, err := lr.ReadlinkIfPossible(filepath.Join(fdDirPath, name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		res = append(res, OpenFile{FD: fd, Target: target})
	}
	return res, nil
}

// dumpOpenFiles reads the open files of every process with
// openFilesDumpCommand.
func (lpm *LinuxProcManager) dumpOpenFiles() (map[int64]plugin.TValue[[]OpenFile], error) {
	cmd, err := lpm.conn.RunCommand(openFilesDumpCommand)
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("reading /proc exited with %d", cmd.ExitStatus)
	}
	return parseOpenFilesDump(cmd.Stdout)
}

// MemoryMap reads the memory map of one process. A kernel thread has an
// empty one.
func (lpm *LinuxProcManager) MemoryMap(pid int64) ([]MemoryRegion, error) {
	if lpm.readsProcByCommand() {
		return lpm.memoryMapByCommand(pid)
	}
	data, err := readProcFile(lpm.conn.FileSystem(), memoryMapPath(pid))
	if err != nil {
		return nil, classifyMemoryMapError(pid, err)
	}
	return parseMemoryMap(bytes.NewReader(data))
}

// memoryMapByCommand reads the memory map of one process with cat, for
// connections whose filesystem cannot read /proc files.
func (lpm *LinuxProcManager) memoryMapByCommand(pid int64) ([]MemoryRegion, error) {
	cmd, err := lpm.conn.RunCommand("cat " + memoryMapPath(pid))
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		msg := strings.TrimSpace(string(stderr))
		switch {
		case strings.Contains(msg, "Permission denied"):
			err = os.ErrPermission
		case strings.Contains(msg, "No such file"):
			err = os.ErrNotExist
		default:
			err = fmt.Errorf("reading %s exited with %d: %s", memoryMapPath(pid), cmd.ExitStatus, msg)
		}
		return nil, classifyMemoryMapError(pid, err)
	}
	return parseMemoryMap(cmd.Stdout)
}

// classifyMemoryMapError names why a memory map could not be read: the
// process belongs to another user (or the scan lacks CAP_SYS_PTRACE in a
// container), or it exited.
func classifyMemoryMapError(pid int64, err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return llx.Forbidden(fmt.Errorf("cannot read the memory map of process %d: %w", pid, err))
	case errors.Is(err, os.ErrNotExist):
		return llx.NotFound(fmt.Errorf("process %d no longer exists: %w", pid, err))
	default:
		return err
	}
}

// OpenFiles reads the open files of every process on Linux, with one
// command. Other systems have no /proc to read them from.
func (upm *UnixProcessManager) OpenFiles() (map[int64]plugin.TValue[[]OpenFile], error) {
	if !upm.platform.IsFamily("linux") {
		return nil, errors.ErrUnsupported
	}
	return (&LinuxProcManager{conn: upm.conn}).dumpOpenFiles()
}

// MemoryMap reads the memory map of one process on Linux, with one command.
func (upm *UnixProcessManager) MemoryMap(pid int64) ([]MemoryRegion, error) {
	if !upm.platform.IsFamily("linux") {
		return nil, errors.ErrUnsupported
	}
	return (&LinuxProcManager{conn: upm.conn}).memoryMapByCommand(pid)
}

// mountNamespace is the link of a process's mount namespace.
func mountNamespace(pid string) string {
	return "/proc/" + pid + "/ns/mnt"
}

// SharesMountNamespace compares the mount namespace of a process with the
// scan's own.
func (lpm *LinuxProcManager) SharesMountNamespace(pid int64) (bool, error) {
	if lpm.readsProcByCommand() {
		return sharesMountNamespaceByCommand(lpm.conn, pid)
	}
	lr, ok := lpm.conn.FileSystem().(afero.LinkReader)
	if !ok {
		return false, errors.New("filesystem does not support readlink")
	}
	self, err := lr.ReadlinkIfPossible(mountNamespace("self"))
	if err != nil {
		return false, err
	}
	other, err := lr.ReadlinkIfPossible(mountNamespace(strconv.FormatInt(pid, 10)))
	if err != nil {
		return false, classifyMemoryMapError(pid, err)
	}
	return self == other, nil
}

// SharesMountNamespace compares the mount namespace of a process with the
// one of the shell that runs the scan's commands.
func (upm *UnixProcessManager) SharesMountNamespace(pid int64) (bool, error) {
	if !upm.platform.IsFamily("linux") {
		return false, errors.ErrUnsupported
	}
	return sharesMountNamespaceByCommand(upm.conn, pid)
}

// sharesMountNamespaceByCommand reads both namespace links in one command:
// the shell's own ($$) and the process's, one per line. BusyBox readlink
// takes one path, hence two calls.
func sharesMountNamespaceByCommand(conn shared.Connection, pid int64) (bool, error) {
	cmd, err := conn.RunCommand("readlink " + mountNamespace("$$") + "; readlink " + mountNamespace(strconv.FormatInt(pid, 10)))
	if err != nil {
		return false, err
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return false, err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	// one line: the process's link was refused or the process exited, and
	// the output does not say which
	if len(lines) != 2 || lines[0] == "" {
		return false, fmt.Errorf("cannot read the mount namespace of process %d", pid)
	}
	return lines[0] == lines[1], nil
}

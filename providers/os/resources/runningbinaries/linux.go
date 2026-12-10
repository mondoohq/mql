// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"bufio"
	"bytes"
	"io"
	"slices"
	"strconv"
	"strings"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

// linuxProcExeScript prints one line per process whose executable the
// scanning user can read: the pid and the executable path, tab separated.
//
// The executable comes from the /proc/<pid>/exe link, since the process name
// /proc reports elsewhere is cut to 15 characters and is not a path. The
// script's own shell is skipped.
//
// A process whose root directory is not the scan's runs inside a container:
// its executable path refers to the container's file system, and the
// container's package database, not the host's, says what owns it. It is
// printed as "foreign" instead of with its path, so a containerised binary is
// not reported as unowned by the host. The root is compared rather than the
// mount namespace, since systemd gives every service with PrivateTmp=,
// ProtectSystem= and the like a mount namespace of its own on the host's
// root. A process that changed its root after it started, as a daemon that
// confines itself with chroot does, still runs a file of the scan's root:
// its exe link is the very file at the path it names, and it is listed.
//
// A process whose exe link cannot be read is one of three things, which
// /proc/<pid>/stat tells apart. The name there is in parentheses and may
// itself hold spaces and parentheses, so the fields are read after the last
// ") ": the state, then the flags as the seventh.
//   - A kernel thread, which has the PF_KTHREAD flag (0x200000) and no
//     executable: printed with an empty path. The flag is the kernel's own
//     mark. The pid and the parent pid are not: in a pid namespace, pid 2 is
//     an ordinary process.
//   - A process that exited, a zombie (state Z or X) or one whose stat is
//     gone: not printed.
//   - Any other process refused the link to the scanning user: printed as
//     "unreadable".
//
// One shell loop rather than reading /proc through the file system: over SSH
// every file read is a round trip, and a host runs hundreds of processes.
const linuxProcExeScript = `for d in /proc/[0-9]*; do
  p=${d#/proc/}
  [ "$p" = "$$" ] && continue
  e=$(readlink "$d/exe" 2>/dev/null) || {
    s=; read -r s 2>/dev/null <"$d/stat"
    set -- ${s##*\) }
    case "$1" in ''|Z|X) continue ;; esac
    case "$7" in ''|*[!0-9]*) continue ;; esac
    if [ $(( $7 & 2097152 )) -ne 0 ]; then printf '%s\t\n' "$p"; else printf '%s\t\t` + procUnreadable + `\n' "$p"; fi
    continue
  }
  [ -n "$e" ] || continue
  [ "$d/root/" -ef / ] || [ "$d/exe" -ef "$e" ] || { printf '%s\t\t` + procForeign + `\n' "$p"; continue; }
  printf '%s\t%s\n' "$p" "$e"
done; exit 0`

// What linuxProcExeScript prints, after two tabs, for a process it names no
// path for.
const (
	procUnreadable = "unreadable"
	procForeign    = "foreign"
)

// memfdPrefix starts the exe link of a process started from memory, which
// has no file at any path.
const memfdPrefix = "/memfd:"

// deletedSuffix is what the kernel appends to /proc/<pid>/exe when the file
// the process was started from no longer exists at its path, typically
// because a package upgrade replaced it.
const deletedSuffix = " (deleted)"

func listLinux(conn shared.Connection) ([]Binary, map[int64]ProcessState, error) {
	cmd, err := runCommand(conn, linuxProcExeScript)
	if err != nil {
		return nil, nil, err
	}
	if cmd.ExitStatus != 0 {
		return nil, nil, commandFailed(cmd, "could not list process executables")
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, nil, err
	}
	bins, err := parseProcExe(bytes.NewReader(out), true)
	if err != nil {
		return nil, nil, err
	}
	states, err := parseProcStates(bytes.NewReader(out))
	if err != nil {
		return nil, nil, err
	}
	return bins, states, nil
}

// parseProcStates reads, from the lines linuxProcExeScript prints, the state
// of every process that parseProcExe does not list under the file it runs: a
// kernel thread ("<pid>\t"), a process of another root or with an unreadable
// executable ("<pid>\t\t<word>"), a process started from memory, and one
// whose file was deleted or replaced at its path, which parseProcExe lists
// under that path all the same.
func parseProcStates(r io.Reader) (map[int64]ProcessState, error) {
	res := map[int64]ProcessState{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		pidField, path, ok := strings.Cut(scanner.Text(), "\t")
		if !ok {
			continue
		}
		pid, err := strconv.ParseInt(pidField, 10, 64)
		if err != nil {
			continue
		}
		path, deleted := strings.CutSuffix(path, deletedSuffix)
		switch {
		case path == "" && !deleted:
			res[pid] = StateKernel
		case path == "\t"+procUnreadable:
			res[pid] = StateUnreadable
		case path == "\t"+procForeign:
			res[pid] = StateForeignRoot
		case strings.HasPrefix(path, memfdPrefix):
			res[pid] = StateFileless
		case deleted && strings.HasPrefix(path, "/"):
			res[pid] = StateReplaced
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

// parseProcExe groups "<pid>\t<path>" lines by executable. With fromProc,
// the content of a file that no longer exists at its path is read through
// /proc/<pid>/exe, which still holds it. Every other file is read at its
// path, which is the running file itself: a remote scan reads /proc only by
// copying the whole file, but a path in pieces.
func parseProcExe(r io.Reader, fromProc bool) ([]Binary, error) {
	byPath := map[string]*Binary{}
	var order []string

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		pidField, path, ok := strings.Cut(scanner.Text(), "\t")
		if !ok {
			continue
		}
		pid, err := strconv.ParseInt(pidField, 10, 64)
		if err != nil {
			continue
		}
		path, deleted := strings.CutSuffix(path, deletedSuffix)
		// An anonymous executable has no path to own or read: a memfd
		// shows as "/memfd:<name>".
		if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, memfdPrefix) {
			continue
		}

		b, ok := byPath[path]
		if !ok {
			b = &Binary{Path: path}
			byPath[path] = b
			order = append(order, path)
		}
		b.Pids = append(b.Pids, pid)
		if fromProc && deleted && b.ContentPath == "" {
			b.ContentPath = "/proc/" + pidField + "/exe"
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	res := make([]Binary, 0, len(order))
	for _, path := range order {
		b := byPath[path]
		slices.Sort(b.Pids)
		res = append(res, *b)
	}
	return res, nil
}

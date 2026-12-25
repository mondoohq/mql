// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// linuxProcExeScript prints one line per process whose executable the
// scanning user can read: the pid and the executable path, tab separated.
//
// The executable comes from the /proc/<pid>/exe link, since the process name
// /proc reports elsewhere is cut to 15 characters and is not a path. The
// script's own shell is skipped.
//
// A process whose exe link cannot be read is one of three things, which
// /proc/<pid>/stat tells apart. The name there is in parentheses and may
// itself hold spaces and parentheses, so the fields are read after the last
// ") ": the state, then the flags as the seventh.
//   - A kernel thread, which has the PF_KTHREAD flag (0x200000) and no
//     executable: skipped.
//   - A process that exited, a zombie (state Z or X) or one whose /proc
//     directory is gone: skipped.
//   - Any other process refused the link to the scanning user, as the
//     processes of other users are to an unprivileged scan: printed as
//     "<pid>\t\tunreadable", so the list can say it is incomplete.
//
// A process whose root directory is not the scan's runs inside a container:
// its executable path refers to the container's file system, and the
// container's package database, not the host's, says what owns it. It is
// left out, so a containerised binary is not reported as unowned by the
// host. The root is compared rather than the mount namespace, since systemd
// gives every service with PrivateTmp=, ProtectSystem= and the like a mount
// namespace of its own on the host's root.
//
// One shell loop rather than reading /proc through the file system: over SSH
// every file read is a round trip, and a host runs hundreds of processes.
const linuxProcExeScript = `for d in /proc/[0-9]*; do
  p=${d#/proc/}
  [ "$p" = "$$" ] && continue
  e=$(readlink "$d/exe" 2>/dev/null) || {
    s=
    if ! read -r s 2>/dev/null <"$d/stat"; then
      [ -d "$d" ] && printf '%s\t\t` + procUnreadable + `\n' "$p"
      continue
    fi
    set -- ${s##*\) }
    case "$1" in ''|Z|X) continue ;; esac
    case "$7" in ''|*[!0-9]*) continue ;; esac
    [ $(( $7 & 2097152 )) -eq 0 ] && printf '%s\t\t` + procUnreadable + `\n' "$p"
    continue
  }
  [ -n "$e" ] || continue
  [ "$d/root/" -ef / ] || continue
  printf '%s\t%s\n' "$p" "$e"
done; exit 0`

// procUnreadable is what linuxProcExeScript prints, after two tabs, for a
// process whose executable the scanning user was refused.
const procUnreadable = "unreadable"

// deletedSuffix is what the kernel appends to /proc/<pid>/exe when the file
// the process was started from no longer exists at its path, typically
// because a package upgrade replaced it.
const deletedSuffix = " (deleted)"

// listLinux returns the executables of the processes the scanning user can
// read. When the executables of other processes were refused, it returns them
// with a partial error that says how many processes are missing: the list is
// true but incomplete.
func listLinux(conn shared.Connection) ([]Binary, error) {
	cmd, err := runCommand(conn, linuxProcExeScript)
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		return nil, commandFailed(cmd, "could not list process executables")
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, err
	}
	bins, err := parseProcExe(bytes.NewReader(out), true)
	if err != nil {
		return nil, err
	}
	// The JVMs among them are the JVMs of the Java servers they run, each of
	// which is an entry of its own. What cannot be read of them is no gap.
	bins = append(bins, javaServerBinaries(conn, bins)...)
	return bins, unreadableError(unreadablePids(out))
}

// unreadablePids returns the pids linuxProcExeScript marked as refused.
func unreadablePids(out []byte) []int64 {
	var res []int64
	for line := range strings.Lines(string(out)) {
		pidField, rest, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t\t")
		if !ok || rest != procUnreadable {
			continue
		}
		if pid, err := strconv.ParseInt(pidField, 10, 64); err == nil {
			res = append(res, pid)
		}
	}
	return res
}

// unreadableError is the partial error for the processes whose executable
// the scan was refused, nil when there are none.
func unreadableError(pids []int64) error {
	if len(pids) == 0 {
		return nil
	}
	return llx.Partial(llx.Forbidden(fmt.Errorf("permission denied reading the executable of %d processes, scan as root to list them", len(pids))))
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
		if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "/memfd:") {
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

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseProcExe(t *testing.T) {
	out := strings.Join([]string{
		"1\t/usr/lib/systemd/systemd",
		"812\t/usr/sbin/php-fpm8.3",
		"640\t/usr/sbin/php-fpm8.3",
		"901\t/opt/app/server (deleted)",
		"84\t/memfd:collector (deleted)",
		"garbage line",
		"x\t/usr/bin/not-a-pid",
	}, "\n")

	bins, err := parseProcExe(strings.NewReader(out), true)
	require.NoError(t, err)

	require.Len(t, bins, 3)
	// a file that is still at its path is read there
	assert.Equal(t, Binary{Path: "/usr/lib/systemd/systemd", Pids: []int64{1}}, bins[0])
	// one entry per file, pids sorted
	assert.Equal(t, Binary{Path: "/usr/sbin/php-fpm8.3", Pids: []int64{640, 812}}, bins[1])
	// a file replaced on disk is reported at its path, and its contents
	// read through /proc, which still holds the running one
	assert.Equal(t, Binary{Path: "/opt/app/server", ContentPath: "/proc/901/exe", Pids: []int64{901}}, bins[2])
}

// Measured: Debian 13.8 container sharing the pid namespace of its
// 7.0.14-linuxkit host, 2026-12-09, lines of linuxProcExeScript run with dash,
// once as root and once as uid 1000. As root: kthreadd and a kernel thread
// print an empty path, the host's processes, whose root is not the
// container's, print "foreign", and a copy of sleep removed while it ran
// prints its path with " (deleted)". As uid 1000, pid 1 prints "unreadable".
// A zombie printed nothing in either run.
// Synthetic: the memfd line, and the line that is not a listing line; no
// target of this session showed them.
// Fails if a state is taken for a binary, or one state for another.
func TestParseProcStates(t *testing.T) {
	out := strings.Join([]string{
		"2\t",
		"99\t",
		"1006\t\tforeign",
		"1\t\tunreadable",
		"66691\t/usr/bin/dash",
		"66706\t/usr/bin/perl",
		"66708\t/tmp/gone (deleted)",
		"123\t/memfd:collector (deleted)",
		"garbage line",
	}, "\n")

	states, err := parseProcStates(strings.NewReader(out))
	require.NoError(t, err)
	assert.Equal(t, map[int64]ProcessState{
		2:     StateKernel,
		99:    StateKernel,
		1006:  StateForeignRoot,
		1:     StateUnreadable,
		66708: StateReplaced,
		123:   StateFileless,
	}, states)

	bins, err := parseProcExe(strings.NewReader(out), true)
	require.NoError(t, err)
	assert.Equal(t, []Binary{
		{Path: "/usr/bin/dash", Pids: []int64{66691}},
		{Path: "/usr/bin/perl", Pids: []int64{66706}},
		{Path: "/tmp/gone", ContentPath: "/proc/66708/exe", Pids: []int64{66708}},
	}, bins)
}

// runProcExeScript runs the listing script with sh over a /proc tree built in
// a temporary directory, since a test cannot choose the processes of the real
// one. Each entry of stats is the stat line of a pid; exe and root name the
// targets of those links, for the pids that have them.
func runProcExeScript(t *testing.T, stats, exe, root map[string]string) ([]Binary, map[int64]ProcessState) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the script needs a POSIX shell")
	}
	dir := t.TempDir()
	for pid, stat := range stats {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, pid), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, pid, "stat"), []byte(stat+"\n"), 0o644))
	}
	for pid, target := range exe {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, pid, "exe")))
	}
	for pid, target := range root {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, pid, "root")))
	}

	script := strings.ReplaceAll(linuxProcExeScript, "/proc/", dir+"/")
	out, err := exec.Command("sh", "-c", script).Output()
	require.NoError(t, err)

	states, err := parseProcStates(strings.NewReader(string(out)))
	require.NoError(t, err)
	bins, err := parseProcExe(strings.NewReader(string(out)), true)
	require.NoError(t, err)
	return bins, states
}

// Synthetic: stat lines in the shape measured for TestParseProcStates
// (kthreadd has flags 2129984, a kernel thread 69238848, a user process
// 4194560). A kernel thread is told by its PF_KTHREAD flag; a process whose
// name holds ") " and whose executable cannot be read is unreadable, not a
// kernel thread; a zombie is not listed. Fails if the flags are read from the
// wrong field of stat, or an unreadable process is dropped.
func TestLinuxProcExeScriptStates(t *testing.T) {
	other := t.TempDir()
	bins, states := runProcExeScript(t, map[string]string{
		"2":  "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"30": "30 (ksoftirqd/13) S 2 0 0 0 -1 69238848 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"40": "40 (a) S 2 x) S 1 40 40 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"45": "45 (sleep) Z 1 45 45 0 -1 4227084 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"50": "50 (true) S 1 50 50 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"60": "60 (jailed) S 1 60 60 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"70": "70 (app) S 1 70 70 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0",
	}, map[string]string{
		"50": "/bin/sh",
		// changed its root after it started: the link is the file at its path
		"60": "/bin/sh",
		// a container's file, which the scan's root has no such path for
		"70": "/app/no-such-file-on-the-scan-root",
	}, map[string]string{
		"50": "/",
		"60": other,
		"70": other,
	})

	assert.Equal(t, map[int64]ProcessState{
		2:  StateKernel,
		30: StateKernel,
		40: StateUnreadable,
		70: StateForeignRoot,
	}, states)
	assert.Equal(t, []Binary{{Path: "/bin/sh", Pids: []int64{50, 60}}}, bins)
}

// Synthetic: a pid namespace without the kernel's threads, as inside a
// container, where pid 2 and its children are ordinary processes; no target
// showed this. Fails if a kernel thread is told by its pid or parent pid,
// which would read an executable nobody could read as no executable at all.
func TestLinuxProcExeScriptPidNamespace(t *testing.T) {
	bins, states := runProcExeScript(t, map[string]string{
		"1": "1 (tini) S 0 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"2": "2 (java) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0",
		"9": "9 (nginx) S 2 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0",
	}, nil, nil)

	assert.Equal(t, map[int64]ProcessState{
		1: StateUnreadable,
		2: StateUnreadable,
		9: StateUnreadable,
	}, states)
	assert.Empty(t, bins)
}

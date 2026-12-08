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

// Measured: Ubuntu 24.04.5 container, 2026-12-08, lines of linuxProcExeScript
// run with dash. Kernel threads print an empty path; pid 1, a sandbox init
// whose executable cannot be read, prints nothing. Fails if a kernel thread is
// taken for a binary, or a binary for a kernel thread.
func TestParseKernelThreads(t *testing.T) {
	out := strings.Join([]string{
		"2\t",
		"3\t",
		"116\t",
		"123\t/memfd:sbx-telemetry-collector (deleted)",
		"127\t/usr/bin/dash",
		"130\t/opt/env-runner/environment-manager",
		"333\t",
		"garbage line",
	}, "\n")

	kthreads, err := parseKernelThreads(strings.NewReader(out))
	require.NoError(t, err)
	assert.Equal(t, []int64{2, 3, 116, 333}, kthreads)

	bins, err := parseProcExe(strings.NewReader(out), true)
	require.NoError(t, err)
	assert.Equal(t, []Binary{
		{Path: "/usr/bin/dash", Pids: []int64{127}},
		{Path: "/opt/env-runner/environment-manager", Pids: []int64{130}},
	}, bins)
}

// Synthetic: the listing script run with sh over a /proc tree built in a
// temporary directory, since a test cannot choose the processes of the real
// one. kthreadd and a thread it started print an empty path; a process whose
// name holds ") " and whose executable cannot be read prints nothing. Fails
// if the parent pid is read from the wrong field of stat.
func TestLinuxProcExeScriptKernelThreads(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the script runs on Linux")
	}
	root := t.TempDir()
	write := func(pid, stat string) {
		require.NoError(t, os.MkdirAll(filepath.Join(root, pid), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, pid, "stat"), []byte(stat+"\n"), 0o644))
	}
	write("2", "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 0")
	write("30", "30 (kworker/0:0-events) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 20 0 1 0 0")
	// a user process named "a) S 2 x" with an unreadable executable
	write("40", "40 (a) S 2 x) S 1 40 40 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0")
	// a process with a readable executable on the scan's root
	write("50", "50 (true) S 1 50 50 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 0")
	require.NoError(t, os.Symlink("/usr/bin/true", filepath.Join(root, "50", "exe")))
	require.NoError(t, os.Symlink("/", filepath.Join(root, "50", "root")))

	script := strings.ReplaceAll(linuxProcExeScript, "/proc/", root+"/")
	out, err := exec.Command("sh", "-c", script).Output()
	require.NoError(t, err)

	kthreads, err := parseKernelThreads(strings.NewReader(string(out)))
	require.NoError(t, err)
	assert.ElementsMatch(t, []int64{2, 30}, kthreads)
	bins, err := parseProcExe(strings.NewReader(string(out)), true)
	require.NoError(t, err)
	assert.Equal(t, []Binary{{Path: "/usr/bin/true", Pids: []int64{50}}}, bins)
}

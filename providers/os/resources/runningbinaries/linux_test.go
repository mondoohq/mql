// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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

func TestUnreadableProcesses(t *testing.T) {
	// Measured: Ubuntu 27.04 daily 2026-12-01 (kernel 7.3.0-9), the listing
	// script run as the unprivileged user "ubuntu", 2026-12-10. Excerpt: pid 1
	// is systemd (root), 1009 systemd-networkd, 2125 the user's own
	// "systemd --user", which is not dumpable. Kernel threads print nothing.
	// Run as root the same host printed 47 paths and no unreadable line.
	out := strings.Join([]string{
		"1\t\tunreadable",
		"1009\t\tunreadable",
		"2125\t\tunreadable",
		"363720\t/usr/bin/bash",
		"7872\t/usr/bin/dbus-broker-launch",
		"7873\t/usr/bin/dbus-broker",
		"",
	}, "\n")

	bins, err := parseProcExe(strings.NewReader(out), true)
	require.NoError(t, err)
	// a refused process is not a binary
	assert.Equal(t, []Binary{
		{Path: "/usr/bin/bash", Pids: []int64{363720}},
		{Path: "/usr/bin/dbus-broker-launch", Pids: []int64{7872}},
		{Path: "/usr/bin/dbus-broker", Pids: []int64{7873}},
	}, bins)

	pids := unreadablePids([]byte(out))
	assert.Equal(t, []int64{1, 1009, 2125}, pids)

	err = unreadableError(pids)
	gaps, ok := llx.CoverageGapsOf(err)
	require.True(t, ok, "a partial result, got %v", err)
	require.Len(t, gaps, 1)
	assert.True(t, errors.Is(gaps[0], llx.ErrForbidden))
	assert.Contains(t, gaps[0].Error(), "3 processes")
}

func TestUnreadableProcessesNone(t *testing.T) {
	// Synthetic: a root scan, every executable read; and a path that
	// happens to contain the marker word is not a refusal.
	out := "1\t/usr/lib/systemd/systemd\n42\t/opt/unreadable\n"
	assert.Empty(t, unreadablePids([]byte(out)))
	assert.NoError(t, unreadableError(nil))
}

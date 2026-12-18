// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseProcStat(t *testing.T) {
	// Measured: /proc/1/stat of a Linux 6.18 host, 2026-12-18.
	s, err := parseProcStat("1 (process_api) S 0 0 0 0 -1 4194560 5811 0 0 0 12 62 0 0 20 0 51 0 3 69349376 2614 18446744073709551615 1 1 0 0 0 0 0 4096 1256 0 0 0 17 1 0 0 0 0 0 0 0 0 0 0 0 0 0")
	require.NoError(t, err)
	assert.Equal(t, procStat{ppid: 0, cpuTicks: 12 + 62, startTicks: 3}, s)

	// Synthetic: a process name holding spaces and parentheses, which a
	// process can set for itself; fields are counted from the last ')'.
	s, err = parseProcStat("42 (a) b (c) S 7 0 0 0 -1 0 0 0 0 0 5 6 0 0 20 0 1 0 900 0 0")
	require.NoError(t, err)
	assert.Equal(t, procStat{ppid: 7, cpuTicks: 11, startTicks: 900}, s)

	// Synthetic: cut short, or not a stat line at all.
	_, err = parseProcStat("42 (a) S 7 0")
	assert.Error(t, err)
	_, err = parseProcStat("no such file")
	assert.Error(t, err)
}

func TestParseProcStatusDetail(t *testing.T) {
	// Measured: the Uid and VmRSS lines of /proc/1/status, Linux 6.18, 2026-12-18.
	d := parseProcStatusDetail(strings.NewReader("Uid:\t0\t0\t0\t0\nVmRSS:\t   10704 kB\n"))
	assert.Equal(t, procStatusDetail{euid: 0, hasUid: true, residentBytes: 10704 * 1024, hasResident: true}, d)

	// Synthetic: a setuid program, whose effective uid differs from the real
	// one, and a kernel thread, which has no VmRSS line.
	d = parseProcStatusDetail(strings.NewReader("Uid:\t1000\t0\t0\t0\n"))
	assert.Equal(t, int64(0), d.euid, "the effective uid, not the real one")
	assert.True(t, d.hasUid)
	assert.False(t, d.hasResident)
}

func TestParseProcDetailDump(t *testing.T) {
	// The start times are btime plus the start ticks over USER_HZ (100),
	// checked against `docker inspect` StartedAt, which was within 0.1s
	// (btime has a resolution of one second).
	t.Run("busybox", func(t *testing.T) {
		// Measured: alpine:3.20 container, BusyBox sh, Linux 6.18,
		// 2026-12-18; its only process is `sleep` in /tmp.
		data, err := os.ReadFile("testdata/detail/alpine3.20.dump")
		require.NoError(t, err)
		res, err := parseProcDetailDump(strings.NewReader(string(data)))
		require.NoError(t, err)
		require.Len(t, res, 1)
		d := res[1]
		require.NotNil(t, d)
		assert.Equal(t, int64(0), d.PPid)
		assert.True(t, d.HasPPid)
		assert.Equal(t, int64(0), d.Uid)
		assert.Equal(t, int64(864*1024), d.ResidentBytes)
		assert.Equal(t, 20*time.Millisecond, d.CPUTime, "utime 2 + stime 0 ticks")
		assert.Equal(t, time.Unix(1797571507, 0).Add(458220*time.Millisecond).UTC(), d.Start)
		assert.Equal(t, "/tmp", d.Cwd)
		assert.True(t, d.HasCwd)
	})

	t.Run("debian", func(t *testing.T) {
		// Measured: debian:12 container, dash, Linux 6.18, 2026-12-18; sh in
		// /var started sleep, so sleep's parent is pid 1.
		data, err := os.ReadFile("testdata/detail/debian12.dump")
		require.NoError(t, err)
		res, err := parseProcDetailDump(strings.NewReader(string(data)))
		require.NoError(t, err)
		require.Len(t, res, 2)
		assert.Equal(t, int64(1), res[7].PPid)
		assert.Equal(t, int64(1556*1024), res[7].ResidentBytes)
		assert.Equal(t, "/var", res[7].Cwd)
		assert.Equal(t, int64(0), res[1].PPid)
		assert.Equal(t, time.Unix(1797571507, 0).Add(458560*time.Millisecond).UTC(), res[1].Start)
	})

	t.Run("unreadable cwd and kernel thread", func(t *testing.T) {
		// Synthetic: another user's process, whose cwd a scan without root
		// cannot read, and a kernel thread without VmRSS.
		dump := "B1000\x00H100\x00" +
			"P2\x002 (kthreadd) S 0 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0\x00Uid:\t0\t0\t0\t0\n\x00\x00"
		res, err := parseProcDetailDump(strings.NewReader(dump))
		require.NoError(t, err)
		assert.False(t, res[2].HasCwd)
		assert.False(t, res[2].HasResident)
	})

	t.Run("no getconf", func(t *testing.T) {
		// Synthetic: an empty tick rate falls back to USER_HZ.
		dump := "B1000\x00H\x00" +
			"P9\x009 (x) S 1 0 0 0 -1 0 0 0 0 0 100 0 0 0 20 0 1 0 200 0 0\x00\x00\x00"
		res, err := parseProcDetailDump(strings.NewReader(dump))
		require.NoError(t, err)
		assert.Equal(t, time.Second, res[9].CPUTime)
		assert.Equal(t, time.Unix(1002, 0).UTC(), res[9].Start)
	})

	t.Run("not a dump", func(t *testing.T) {
		// Synthetic: an error message, and a dump cut short.
		_, err := parseProcDetailDump(strings.NewReader("sh: cd: can't cd to /proc\n"))
		assert.Error(t, err)
		_, err = parseProcDetailDump(strings.NewReader("B1000\x00H100\x00P9\x009 (x) S\x00"))
		assert.Error(t, err)
	})
}

func TestParsePsDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		// Measured: procps-ng ps TIME and ELAPSED columns, Linux 6.18.
		"00:00:00": 0,
		"00:14":    14 * time.Second,
		// Synthetic: the day and hour forms of ps(1), and the fractional
		// seconds macOS and the BSDs print.
		"1-02:03:04": 26*time.Hour + 3*time.Minute + 4*time.Second,
		"12:01:02":   12*time.Hour + time.Minute + 2*time.Second,
		"0:00.03":    30 * time.Millisecond,
	} {
		got, err := parsePsDuration(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "12", "a:b", "1-x:00:00"} {
		_, err := parsePsDuration(in)
		assert.Error(t, err, in)
	}
}

func TestParsePsDetail(t *testing.T) {
	// Measured: procps-ng `ps -o pid,ppid,uid,rss,time,etime` through docker top,
	// Linux 6.18, 2026-12-18, the header removed as the docker API does.
	// The host's `date +%s` at the time was 1797571979.
	now := time.Unix(1797571979, 0)
	res := parsePsDetail(strings.NewReader(
		"1808 1784 0 1688 00:00:00 00:14\n"+
			"1822 1808 0 1556 00:00:00 00:14\n"), now)
	require.Len(t, res, 2)
	assert.Equal(t, int64(1808), res[1822].PPid)
	assert.Equal(t, int64(1688*1024), res[1808].ResidentBytes)
	assert.True(t, res[1808].HasCPU)
	assert.Equal(t, time.Unix(1797571965, 0).UTC(), res[1808].Start)
	assert.False(t, res[1808].HasCwd, "ps does not report the working directory")

	// Synthetic: a line that does not have the six columns is left out.
	res = parsePsDetail(strings.NewReader("garbage\n5 1 0 4 00:00:01\n"), now)
	assert.Empty(t, res)
}

func TestParsePsDetailWithClock(t *testing.T) {
	// Synthetic: the target's clock line, then the processes.
	res, err := parsePsDetailWithClock(strings.NewReader("1000\n5 1 501 4 0:00.03 01:40\n"))
	require.NoError(t, err)
	assert.Equal(t, time.Unix(900, 0).UTC(), res[5].Start)
	assert.Equal(t, int64(501), res[5].Uid)

	_, err = parsePsDetailWithClock(strings.NewReader(""))
	assert.Error(t, err)
	_, err = parsePsDetailWithClock(strings.NewReader("ps: illegal option\n"))
	assert.Error(t, err)
}

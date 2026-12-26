// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package loginsession

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wholeFile = 1 << 30

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return data
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	res, err := time.Parse(time.RFC3339Nano, s)
	require.NoError(t, err)
	return res
}

func readWtmpBytes(t *testing.T, data []byte) []Login {
	t.Helper()
	logins, skipped, err := ReadWtmp(bytes.NewReader(data), int64(len(data)), wholeFile)
	require.NoError(t, err)
	require.False(t, skipped)
	return logins
}

// rewrite converts records of the 384-byte little-endian layout to another
// layout, field by field.
func rewrite(data []byte, size int, order binary.AppendByteOrder, time64 bool) []byte {
	le := binary.LittleEndian
	var out []byte
	for ; len(data) >= 384; data = data[384:] {
		var b []byte
		b = order.AppendUint16(b, le.Uint16(data))
		b = append(b, 0, 0)
		b = order.AppendUint32(b, le.Uint32(data[4:]))
		b = append(b, data[8:332]...)
		b = append(b, 0, 0, 0, 0) // ut_exit
		sec, usec := le.Uint32(data[340:]), le.Uint32(data[344:])
		if time64 {
			b = order.AppendUint64(b, 0)
			b = order.AppendUint64(b, uint64(sec))
			b = order.AppendUint64(b, uint64(usec))
		} else {
			b = order.AppendUint32(b, 0)
			b = order.AppendUint32(b, sec)
			b = order.AppendUint32(b, usec)
		}
		out = append(out, b...)
		out = append(out, make([]byte, size-len(b))...)
	}
	return out
}

func TestReadWtmp(t *testing.T) {
	// Measured: debian:12 with OpenSSH 9.2, 2026-12-24, two `ssh -tt` logins.
	// The first one had ended, and sshd wrote no logout record for it: `last`
	// prints the start of the second login as its end. Expected values are from
	// `utmpdump`.
	t.Run("sshd without logout records", func(t *testing.T) {
		assert.Equal(t, []Login{
			{User: "alice", TTY: "pts/1", RemoteHost: "127.0.0.1", LoginAt: at(t, "2026-12-24T22:25:46.436069Z"), Sources: []string{"wtmp"}},
			{User: "alice", TTY: "pts/1", RemoteHost: "127.0.0.1", LoginAt: at(t, "2026-12-24T22:25:55.799706Z"), Sources: []string{"wtmp"}},
		}, readWtmpBytes(t, fixture(t, "debian12-wtmp")))
	})

	// Synthetic: logout, clean shutdown, crash and a graphical login, encoded
	// by util-linux `utmpdump -r`; no target showed this. `last -F` reads the
	// same ends: root "down" at 10:00, bob logged out at 09:30, carol "crash",
	// the last bob "no logout".
	lifecycle := []Login{
		{User: "root", TTY: "tty1", LoginAt: at(t, "2026-12-01T08:05:00.25Z"), LogoutAt: at(t, "2026-12-01T10:00:00Z"), Sources: []string{"wtmp"}},
		{User: "bob", TTY: "pts/0", RemoteHost: "192.0.2.10", LoginAt: at(t, "2026-12-01T09:00:00Z"), LogoutAt: at(t, "2026-12-01T09:30:00Z"), Sources: []string{"wtmp"}},
		{User: "carol", TTY: "tty7", LoginAt: at(t, "2026-12-02T08:10:00Z"), Sources: []string{"wtmp"}},
		{User: "bob", TTY: "pts/0", RemoteHost: "2001:db8::7", LoginAt: at(t, "2026-12-03T09:00:00Z"), Sources: []string{"wtmp"}},
	}
	t.Run("lifecycle", func(t *testing.T) {
		assert.Equal(t, lifecycle, readWtmpBytes(t, fixture(t, "utmpdump-lifecycle")))
	})

	// Synthetic: the same records in the layouts of other architectures. The
	// aarch64 sizes and offsets are from compiling glibc 2.39's arm64 headers
	// (sizeof 400, ut_tv at 344, 16 bytes).
	t.Run("aarch64", func(t *testing.T) {
		assert.Equal(t, lifecycle, readWtmpBytes(t, rewrite(fixture(t, "utmpdump-lifecycle"), 400, binary.LittleEndian, true)))
	})
	t.Run("aarch64, one record", func(t *testing.T) {
		one := rewrite(fixture(t, "debian12-wtmp")[:384], 400, binary.LittleEndian, true)
		logins := readWtmpBytes(t, one)
		require.Len(t, logins, 1)
		assert.Equal(t, at(t, "2026-12-24T22:25:46.436069Z"), logins[0].LoginAt)
	})
	t.Run("big-endian", func(t *testing.T) {
		assert.Equal(t, lifecycle, readWtmpBytes(t, rewrite(fixture(t, "utmpdump-lifecycle"), 384, binary.BigEndian, false)))
	})

	// Synthetic: a record being written while the file is read.
	t.Run("partial last record", func(t *testing.T) {
		data := fixture(t, "debian12-wtmp")
		assert.Len(t, readWtmpBytes(t, data[:384+100]), 1)
	})

	// Synthetic: a remote host name with bytes that are not UTF-8.
	t.Run("invalid UTF-8", func(t *testing.T) {
		data := fixture(t, "debian12-wtmp")
		copy(data[76:], "ev\xffil\x00")
		assert.Equal(t, "ev\uFFFDil", readWtmpBytes(t, data)[0].RemoteHost)
	})

	// Synthetic: not a utmp file.
	t.Run("other content", func(t *testing.T) {
		data := bytes.Repeat([]byte("log line\n"), 200)
		_, _, err := ReadWtmp(bytes.NewReader(data), int64(len(data)), wholeFile)
		assert.ErrorIs(t, err, ErrNotUtmp)
	})
}

// Synthetic: a file longer than the window is read from a record boundary,
// with and without a reader that can seek (files in a container cannot).
func TestReadWtmpWindow(t *testing.T) {
	data := bytes.Repeat(fixture(t, "utmpdump-lifecycle"), 20) // 220 records
	second := fixture(t, "debian12-wtmp")[384:]
	data = append(data, second...)
	window := int64(384 + 100) // room for one whole record

	for name, r := range map[string]io.Reader{
		"seekable":     bytes.NewReader(data),
		"not seekable": io.MultiReader(bytes.NewReader(data)),
	} {
		t.Run(name, func(t *testing.T) {
			logins, skipped, err := ReadWtmp(r, int64(len(data)), window)
			require.NoError(t, err)
			assert.True(t, skipped)
			require.Len(t, logins, 1)
			assert.Equal(t, "alice", logins[0].User)
		})
	}
}

// Measured: debian:12 with OpenSSH 9.2, 2026-12-24: a wrong password for
// alice, then one attempt with an unknown user, which sshd recorded twice.
// Expected values are from `utmpdump`.
func TestReadBtmp(t *testing.T) {
	data := fixture(t, "debian12-btmp")
	failures, _, err := ReadBtmp(bytes.NewReader(data), int64(len(data)), wholeFile)
	require.NoError(t, err)
	assert.Equal(t, []Login{
		{User: "alice", TTY: "ssh:notty", RemoteHost: "127.0.0.1", LoginAt: at(t, "2026-12-24T22:25:51Z")},
		{User: "nosuchuser", TTY: "ssh:notty", RemoteHost: "127.0.0.1", LoginAt: at(t, "2026-12-24T22:25:52Z")},
		{User: "nosuchuser", TTY: "ssh:notty", RemoteHost: "127.0.0.1", LoginAt: at(t, "2026-12-24T22:25:54Z")},
	}, failures)
}

func TestMergeHistory(t *testing.T) {
	// Measured: debian:13, 2026-12-24. sshd wrote both logins to wtmp and to
	// wtmpdb (rows read with Python's sqlite3); only wtmpdb has the logout.
	t.Run("both logs", func(t *testing.T) {
		db := []Login{
			WtmpdbLogin("alice", "pts/1", "127.0.0.1", 1798151133898772, 0),
			WtmpdbLogin("alice", "pts/1", "127.0.0.1", 1798151124527142, 1798151126544853),
		}
		got := MergeHistory(readWtmpBytes(t, fixture(t, "debian13-wtmp")), db)
		both := []string{"wtmpdb", "wtmp"}
		assert.Equal(t, []Login{
			{User: "alice", TTY: "pts/1", RemoteHost: "127.0.0.1", LoginAt: at(t, "2026-12-24T22:25:33.898772Z"), Sources: both},
			{User: "alice", TTY: "pts/1", RemoteHost: "127.0.0.1", LoginAt: at(t, "2026-12-24T22:25:24.527142Z"), LogoutAt: at(t, "2026-12-24T22:25:26.544853Z"), Sources: both},
		}, got)
	})

	// Synthetic: logins only one of the logs has, and two in the same second.
	t.Run("one log", func(t *testing.T) {
		wtmp := []Login{
			{User: "a", TTY: "tty1", LoginAt: time.Unix(100, 0), Sources: []string{"wtmp"}},
			{User: "b", TTY: "pts/0", LoginAt: time.Unix(300, 0), Sources: []string{"wtmp"}},
			{User: "b", TTY: "pts/0", LoginAt: time.Unix(300, 5), Sources: []string{"wtmp"}},
		}
		db := []Login{{User: "b", TTY: "pts/0", LoginAt: time.Unix(300, 0), Sources: []string{"wtmpdb"}}}
		got := MergeHistory(wtmp, db)
		require.Len(t, got, 3)
		assert.Equal(t, "a", got[2].User)
	})
}

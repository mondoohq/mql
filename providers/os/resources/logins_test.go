// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func newLogins(t *testing.T, fs afero.Fs, pf *inventory.Platform, args map[string]*llx.RawData) *mqlLogins {
	t.Helper()
	if args == nil {
		args = map[string]*llx.RawData{}
	}
	res, err := NewResource(memFSRuntimeOn(t, fs, pf), "logins", args)
	require.NoError(t, err)
	return res.(*mqlLogins)
}

func loginsFixtureFs(t *testing.T, files map[string]string) afero.Fs {
	t.Helper()
	mem := afero.NewMemMapFs()
	for path, name := range files {
		data, err := os.ReadFile("loginsession/testdata/" + name)
		require.NoError(t, err)
		writeMemFSFile(t, mem, path, data)
	}
	return mem
}

// Measured: debian:13 with OpenSSH and pam_wtmpdb, 2026-12-24. The two logins
// are in wtmp and in wtmpdb; `wtmpdb last -F` prints the first as ended at
// 22:25:26 and the second as still logged in.
func TestLoginsDebian13(t *testing.T) {
	for name, dbPath := range map[string]string{
		"upstream path": "/var/lib/wtmpdb/wtmp.db",
		"debian path":   "/var/log/wtmp.db",
	} {
		t.Run(name, func(t *testing.T) {
			l := newLogins(t, loginsFixtureFs(t, map[string]string{
				"/var/log/wtmp": "debian13-wtmp",
				dbPath:          "debian13-wtmp.db",
			}), debianPlatform, nil)
			list := l.GetList()
			require.NoError(t, list.Error)
			require.Len(t, list.Data, 2)

			newest, oldest := list.Data[0].(*mqlLogin), list.Data[1].(*mqlLogin)
			assert.Equal(t, []any{"wtmpdb", "wtmp"}, newest.Sources.Data)
			assert.True(t, newest.LoggedOutAt.IsNull())
			assert.Equal(t, "2026-12-24T22:25:26.544853Z", oldest.LoggedOutAt.Data.UTC().Format(time.RFC3339Nano))
			assert.False(t, l.GetTruncated().Data)
		})
	}
}

// Measured: the wtmp and btmp of debian:12, 2026-12-24. since and max are
// chosen between the measured times.
func TestLoginsBounds(t *testing.T) {
	fs := loginsFixtureFs(t, map[string]string{"/var/log/wtmp": "debian12-wtmp", "/var/log/btmp": "debian12-btmp"})
	writeMemFSFile(t, fs, "/etc/passwd", []byte(passwdAlice))

	l := newLogins(t, fs, debianPlatform, map[string]*llx.RawData{"max": llx.IntData(1)})
	list := l.GetList()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	assert.Equal(t, 55, list.Data[0].(*mqlLogin).LoggedInAt.Data.Second())
	assert.True(t, l.GetTruncated().Data)
	failures := l.GetFailures()
	require.NoError(t, failures.Error)
	require.Len(t, failures.Data, 1)
	assert.Equal(t, 54, failures.Data[0].(*mqlLoginFailure).AttemptedAt.Data.Second())
	assert.True(t, l.GetFailuresTruncated().Data)

	since := time.Date(2026, 12, 24, 22, 25, 52, 0, time.UTC)
	l = newLogins(t, fs, debianPlatform, map[string]*llx.RawData{"since": llx.TimeData(since)})
	assert.Len(t, l.GetList().Data, 1)
	assert.False(t, l.GetTruncated().Data)
	assert.Len(t, l.GetFailures().Data, 2)
}

func TestLoginsErrors(t *testing.T) {
	// Measured: the alpine:3.20 image has neither log.
	t.Run("no history", func(t *testing.T) {
		l := newLogins(t, afero.NewMemMapFs(), debianPlatform, nil)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(l.GetList().Error))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(l.GetFailures().Error))
	})

	// Measured: the debian:12 image ships both files empty.
	t.Run("empty files", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/var/log/wtmp", nil)
		l := newLogins(t, mem, debianPlatform, nil)
		list := l.GetList()
		require.NoError(t, list.Error)
		assert.Empty(t, list.Data)
	})

	// Synthetic: btmp refused, as for a user that is not root. The logins are
	// still answered.
	t.Run("btmp refused", func(t *testing.T) {
		mem := loginsFixtureFs(t, map[string]string{"/var/log/wtmp": "debian12-wtmp", "/var/log/btmp": "debian12-btmp"})
		l := newLogins(t, &denyFs{Fs: mem, deny: "/var/log/btmp"}, debianPlatform, nil)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(l.GetFailures().Error))
		assert.Len(t, l.GetList().Data, 2)
	})

	// Synthetic: files of another format.
	t.Run("other content", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/var/log/wtmp", []byte("plain text, not a record\n"))
		l := newLogins(t, mem, debianPlatform, nil)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(l.GetList().Error))
	})

	// Synthetic: macOS keeps another format, which is not read.
	t.Run("not linux", func(t *testing.T) {
		mem := loginsFixtureFs(t, map[string]string{"/var/log/wtmp": "debian12-wtmp"})
		l := newLogins(t, mem, &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}, nil)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(l.GetList().Error))
	})
}

// passwdAlice is the local account of the fixtures.
const passwdAlice = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"

func TestLoginFailurePasswords(t *testing.T) {
	// Measured: debian:12, 2026-12-25. At the console a password was entered as
	// the user name, then alice logged in; login(1) recorded "UNKNOWN". Over
	// SSH "bluebird7" was used as the user name, then alice logged in; sshd
	// recorded it as entered, twice. The older attempts are those of
	// debian12-btmp.
	mem := loginsFixtureFs(t, map[string]string{
		"/var/log/wtmp": "debian12-mistyped-wtmp",
		"/var/log/btmp": "debian12-mistyped-btmp",
	})
	writeMemFSFile(t, mem, "/etc/passwd", []byte(passwdAlice))
	failures := newLogins(t, mem, debianPlatform, nil).GetFailures()
	require.NoError(t, failures.Error)

	type row struct {
		user, next string
		password   bool
	}
	var got []row
	for _, x := range failures.Data {
		f := x.(*mqlLoginFailure)
		r := row{user: f.UserName.Data}
		assert.Equal(t, r.user == "", f.UserName.IsNull())
		possible := f.GetPossiblePassword()
		require.NoError(t, possible.Error)
		r.password = possible.Data
		next := f.GetNextLogin()
		require.NoError(t, next.Error)
		if !next.IsNull() {
			r.next = next.Data.UserName.Data
		}
		got = append(got, r)
		// what was entered must not appear anywhere
		assert.NotContains(t, f.MqlID(), "bluebird7")
	}
	assert.Equal(t, []row{
		{next: "alice", password: true},  // bluebird7
		{next: "alice", password: true},  // bluebird7
		{next: "alice", password: false}, // UNKNOWN
		{next: "alice", password: true},  // nosuchuser
		{next: "alice", password: true},  // nosuchuser
		{user: "alice", next: "alice", password: false},
	}, got)
}

// Synthetic: an account without a local entry, as from a directory service, is
// known from its logins.
func TestLoginFailureDirectoryAccount(t *testing.T) {
	mem := loginsFixtureFs(t, map[string]string{"/var/log/wtmp": "debian12-wtmp", "/var/log/btmp": "debian12-btmp"})
	writeMemFSFile(t, mem, "/etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\n"))
	failures := newLogins(t, mem, debianPlatform, nil).GetFailures()
	require.NoError(t, failures.Error)
	require.Len(t, failures.Data, 3)
	assert.Equal(t, "alice", failures.Data[2].(*mqlLoginFailure).UserName.Data)
	assert.True(t, failures.Data[0].(*mqlLoginFailure).UserName.IsNull())
}

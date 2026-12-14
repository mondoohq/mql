// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The plists in testdata/macos-authorizationdb are the output of
// `/usr/bin/security -q authorizationdb read <name>`, run as a non-root user.
// Measured: macOS 27.2.1 (26B131), 2026-12-07.
func readAuthorizationRightFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "macos-authorizationdb", name+".plist"))
	require.NoError(t, err)
	return data
}

func TestParseAuthorizationRight(t *testing.T) {
	// Measured: macOS 27.2.1 (26B131), 2026-12-07. A `user` class right, the
	// shape every System Settings pane right has.
	t.Run("user class right", func(t *testing.T) {
		r, err := parseAuthorizationRight(readAuthorizationRightFixture(t, "system.preferences.sharing"))
		require.NoError(t, err)
		require.NotNil(t, r.Class)
		assert.Equal(t, "user", *r.Class)
		require.NotNil(t, r.Group)
		assert.Equal(t, "admin", *r.Group)
		require.NotNil(t, r.Shared)
		assert.False(t, *r.Shared)
		require.NotNil(t, r.AuthenticateUser)
		assert.True(t, *r.AuthenticateUser)
		require.NotNil(t, r.AllowRoot)
		assert.True(t, *r.AllowRoot)
		require.NotNil(t, r.SessionOwner)
		assert.False(t, *r.SessionOwner)
		require.NotNil(t, r.Timeout)
		assert.Equal(t, int64(2147483647), *r.Timeout)
		require.NotNil(t, r.Tries)
		assert.Equal(t, int64(10000), *r.Tries)
		require.NotNil(t, r.Version)
		assert.Equal(t, int64(0), *r.Version)
		require.NotNil(t, r.Comment)
		assert.Equal(t, "Checked by the Admin framework when making changes to the Sharing preference pane.", *r.Comment)
		assert.Nil(t, r.Rule)
		assert.Nil(t, r.KOfN)
		assert.Nil(t, r.Mechanisms)
		assert.Nil(t, r.PasswordOnly)

		// `date -u -r 1735200394` (756893194 + 978307200) prints
		// Thu Dec 26 08:06:34 UTC 2024.
		created := cfAbsoluteTime(r.Created)
		require.NotNil(t, created)
		assert.Equal(t, time.Date(2024, 12, 26, 8, 6, 34, 0, time.UTC), created.Truncate(time.Second))
	})

	// Measured: macOS 27.2.1 (26B131), 2026-12-07. A right with a 300 second
	// credential timeout, unlike the System Settings rights.
	t.Run("timeout", func(t *testing.T) {
		r, err := parseAuthorizationRight(readAuthorizationRightFixture(t, "system.privilege.admin"))
		require.NoError(t, err)
		require.NotNil(t, r.Timeout)
		assert.Equal(t, int64(300), *r.Timeout)
	})

	// Measured: macOS 27.2.1 (26B131), 2026-12-07. A `rule` class entry that
	// grants the right when either of two rules succeeds.
	t.Run("rule class with k-of-n", func(t *testing.T) {
		r, err := parseAuthorizationRight(readAuthorizationRightFixture(t, "com.apple.trust-settings.admin"))
		require.NoError(t, err)
		require.NotNil(t, r.Class)
		assert.Equal(t, "rule", *r.Class)
		assert.Equal(t, []string{"entitled", "authenticate-admin"}, r.Rule)
		require.NotNil(t, r.KOfN)
		assert.Equal(t, int64(1), *r.KOfN)
		require.NotNil(t, r.Version)
		assert.Equal(t, int64(1), *r.Version)
		assert.Nil(t, r.Shared)
		assert.Nil(t, r.Group)
		assert.Nil(t, r.AuthenticateUser)
	})

	// Measured: macOS 27.2.1 (26B131), 2026-12-07. The screen saver unlock
	// right, which a screen-lock audit checks.
	t.Run("rule class with one rule", func(t *testing.T) {
		r, err := parseAuthorizationRight(readAuthorizationRightFixture(t, "system.login.screensaver"))
		require.NoError(t, err)
		assert.Equal(t, []string{"authenticate-session-owner"}, r.Rule)
		assert.Nil(t, r.KOfN)
		assert.Nil(t, r.Comment)
	})

	// Measured: macOS 27.2.1 (26B131), 2026-12-07.
	t.Run("evaluate-mechanisms class", func(t *testing.T) {
		r, err := parseAuthorizationRight(readAuthorizationRightFixture(t, "system.login.console"))
		require.NoError(t, err)
		require.NotNil(t, r.Class)
		assert.Equal(t, "evaluate-mechanisms", *r.Class)
		require.Len(t, r.Mechanisms, 16)
		assert.Equal(t, "builtin:prelogin", r.Mechanisms[0])
		assert.Equal(t, "builtin:reset-password,privileged", r.Mechanisms[4])
		assert.Equal(t, "loginwindow:done", r.Mechanisms[15])
		require.NotNil(t, r.Shared)
		assert.True(t, *r.Shared)
		require.NotNil(t, r.Version)
		assert.Equal(t, int64(12), *r.Version)
	})

	// Measured: macOS 27.2.1 (26B131), 2026-12-07.
	t.Run("allow class sets no options", func(t *testing.T) {
		r, err := parseAuthorizationRight(readAuthorizationRightFixture(t, "allow"))
		require.NoError(t, err)
		require.NotNil(t, r.Class)
		assert.Equal(t, "allow", *r.Class)
		assert.Nil(t, r.Shared)
		assert.Nil(t, r.AuthenticateUser)
		assert.Nil(t, r.AllowRoot)
		assert.Nil(t, r.Timeout)
		assert.Nil(t, r.Tries)
	})

	// Synthetic: empty output, as from a failed read; no target showed this
	// with exit code 0.
	t.Run("empty", func(t *testing.T) {
		_, err := parseAuthorizationRight([]byte("  \n"))
		assert.Error(t, err)
	})

	// Synthetic: output that is not a plist; no target showed this.
	t.Run("not a plist", func(t *testing.T) {
		_, err := parseAuthorizationRight([]byte("NO (-60005)\n"))
		assert.Error(t, err)
	})
}

func TestCfAbsoluteTime(t *testing.T) {
	// Synthetic: the reference date itself.
	zero := 0.0
	got := cfAbsoluteTime(&zero)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), *got)

	// Synthetic: fractional seconds are kept.
	half := 1.5
	got = cfAbsoluteTime(&half)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2001, 1, 1, 0, 0, 1, 500_000_000, time.UTC), *got)

	// Synthetic: absent or non-finite values are null, not a year-1 time.
	assert.Nil(t, cfAbsoluteTime(nil))
	nan := math.NaN()
	assert.Nil(t, cfAbsoluteTime(&nan))
	inf := math.Inf(1)
	assert.Nil(t, cfAbsoluteTime(&inf))
}

func TestAuthorizationRightArgs(t *testing.T) {
	// Measured: macOS 27.2.1 (26B131), 2026-12-07.
	r, err := parseAuthorizationRight(readAuthorizationRightFixture(t, "com.apple.trust-settings.admin"))
	require.NoError(t, err)
	args := authorizationRightArgs("com.apple.trust-settings.admin", r)

	assert.Equal(t, "com.apple.trust-settings.admin", args["__id"].Value)
	assert.Equal(t, "com.apple.trust-settings.admin", args["name"].Value)
	assert.Equal(t, "rule", args["class"].Value)
	assert.Equal(t, int64(1), args["kOfN"].Value)
	// Keys the entry does not set are null, not false or zero.
	assert.Equal(t, llx.NilData, args["shared"])
	assert.Equal(t, llx.NilData, args["group"])
	assert.Equal(t, llx.NilData, args["timeout"])
	assert.Equal(t, llx.NilData, args["mechanisms"])

	// Measured: macOS 27.2.1 (26B131), 2026-12-07.
	r, err = parseAuthorizationRight(readAuthorizationRightFixture(t, "system.login.console"))
	require.NoError(t, err)
	args = authorizationRightArgs("system.login.console", r)
	mechanisms, ok := args["mechanisms"].Value.([]any)
	require.True(t, ok)
	assert.Len(t, mechanisms, 16)
	assert.Equal(t, "builtin:prelogin", mechanisms[0])
}

func TestParseAuthorizationDbList(t *testing.T) {
	sharing := string(readAuthorizationRightFixture(t, "system.preferences.sharing"))
	screensaver := string(readAuthorizationRightFixture(t, "system.login.screensaver"))

	// Synthetic: the list script's output assembled from plists measured on
	// macOS 27.2.1 (26B131); listing needs root, which the measuring account
	// did not have.
	t.Run("entries", func(t *testing.T) {
		out := authorizationDbMarker + "system.login.screensaver\n" + screensaver +
			authorizationDbMarker + "system.preferences.sharing\n" + sharing
		entries, skipped := parseAuthorizationDbList(out)
		assert.Equal(t, 0, skipped)
		require.Len(t, entries, 2)
		assert.Equal(t, "system.login.screensaver", entries[0].name)
		assert.Equal(t, []string{"authenticate-session-owner"}, entries[0].right.Rule)
		assert.Equal(t, "system.preferences.sharing", entries[1].name)
		require.NotNil(t, entries[1].right.Group)
		assert.Equal(t, "admin", *entries[1].right.Group)
	})

	// Synthetic: an entry removed between listing and reading prints only its
	// marker; it is skipped and counted, and the entries around it survive.
	t.Run("unreadable entry is skipped", func(t *testing.T) {
		out := authorizationDbMarker + "system.login.screensaver\n" + screensaver +
			authorizationDbMarker + "com.example.removed\n" +
			authorizationDbMarker + "system.preferences.sharing\n" + sharing
		entries, skipped := parseAuthorizationDbList(out)
		assert.Equal(t, 1, skipped)
		require.Len(t, entries, 2)
		assert.Equal(t, "system.login.screensaver", entries[0].name)
		assert.Equal(t, "system.preferences.sharing", entries[1].name)
	})

	// Synthetic: an empty database.
	t.Run("empty", func(t *testing.T) {
		entries, skipped := parseAuthorizationDbList("")
		assert.Empty(t, entries)
		assert.Equal(t, 0, skipped)
	})
}

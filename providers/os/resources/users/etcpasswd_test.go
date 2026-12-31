// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package users_test

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/shadow"
	"go.mondoo.com/mql/providers/os/resources/users"
)

func TestParseEtcPasswdSkipsMalformedUidGid(t *testing.T) {
	// A line with a non-numeric uid/gid must be skipped, not surfaced as a
	// phantom uid 0 (root) account.
	const passwd = `root:x:0:0:root:/root:/bin/bash
broken:x:notanumber:1:broken uid:/home/broken:/bin/sh
brokengid:x:1001:notanumber:broken gid:/home/brokengid:/bin/sh
alice:x:1000:1000:Alice:/home/alice:/bin/bash
`

	m, err := users.ParseEtcPasswd(strings.NewReader(passwd))
	require.NoError(t, err)
	require.Equal(t, 2, len(m), "malformed uid/gid lines should be skipped")

	assert.Equal(t, "root", m[0].Name)
	assert.Equal(t, int64(0), m[0].Uid)
	assert.Equal(t, "alice", m[1].Name)
	assert.Equal(t, int64(1000), m[1].Uid)
	assert.Equal(t, int64(1000), m[1].Gid)
}

func TestParseLinuxEtcPasswd(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/debian.toml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := mock.FileSystem().Open("/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, err)
	defer f.Close()

	m, err := users.ParseEtcPasswd(f)
	assert.Nil(t, err)
	assert.Equal(t, 13, len(m), "detected the right amount of services")

	assert.Equal(t, "root", m[0].Name, "detected user name")
	assert.Equal(t, int64(0), m[0].Uid, "detected uid")
	assert.Equal(t, int64(0), m[0].Gid, "detected gid")
	assert.Equal(t, "root", m[0].Description, "user description")
	assert.Equal(t, "/root", m[0].Home, "detected user home")
	assert.Equal(t, "/bin/bash", m[0].Shell, "detected user shell")
}

func TestParseFreebsdLinuxEtcPasswd(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/freebsd12.toml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := mock.FileSystem().Open("/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, err)
	defer f.Close()

	m, err := users.ParseEtcPasswd(f)
	assert.Nil(t, err)
	assert.Equal(t, 28, len(m), "detected the right amount of services")

	assert.Equal(t, "root", m[0].Name, "detected user name")
	assert.Equal(t, int64(0), m[0].Uid, "detected uid")
	assert.Equal(t, int64(0), m[0].Gid, "detected gid")
	assert.Equal(t, "Charlie &", m[0].Description, "user description")
	assert.Equal(t, "/root", m[0].Home, "detected user home")
	assert.Equal(t, "/bin/csh", m[0].Shell, "detected user shell")
}

func TestParseLinuxGetentPasswd(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Family: []string{"os", "unix", "linux", "redhat"},
		},
	}, mock.WithPath("./testdata/oraclelinux_getent_passwd.toml"))
	require.NoError(t, err)
	m, err := users.ResolveManager(conn)
	require.Nil(t, err)

	list, err := m.List()
	require.Nil(t, err)
	assert.Equal(t, 20, len(list), "detected the right amount of users")

	assert.Equal(t, "root", list[0].Name, "detected user name")
	assert.Equal(t, int64(0), list[0].Uid, "detected uid")
	assert.Equal(t, int64(0), list[0].Gid, "detected gid")
	assert.Equal(t, "root", list[0].Description, "user description")
	assert.Equal(t, "/root", list[0].Home, "detected user home")
	assert.Equal(t, "/bin/bash", list[0].Shell, "detected user shell")
}

// glibc reads /etc/passwd with no line limit, so a user after a very long
// line (a 70 KB GECOS field) still exists. Stopping at the long line hides
// every later account, including a second uid 0.
func TestParseEtcPasswdKeepsUsersAfterLongLine(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"longgecos:x:1001:1001:" + strings.Repeat("g", 70*1024) + ":/home/longgecos:/bin/bash\n" +
		"toor:x:0:0:hidden root:/root:/bin/sh\n"

	m, err := users.ParseEtcPasswd(strings.NewReader(passwd))
	require.NoError(t, err)
	require.Len(t, m, 3)
	assert.Equal(t, "longgecos", m[1].Name)
	assert.Len(t, m[1].Description, 70*1024)
	assert.Equal(t, "toor", m[2].Name)
	assert.Equal(t, int64(0), m[2].Uid)
}

// A read error must fail the parse rather than return the users read so far
// as if they were the whole file.
func TestParseEtcPasswdReturnsReadError(t *testing.T) {
	r := io.MultiReader(strings.NewReader("root:x:0:0:root:/root:/bin/bash\n"), iotest.ErrReader(errors.New("read failed")))
	_, err := users.ParseEtcPasswd(r)
	require.Error(t, err)
}

// A line over the 16 MiB cap must fail the parse, not end it quietly with the
// users read so far.
func TestParseEtcPasswdLineOverCapFails(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"longgecos:x:1001:1001:" + strings.Repeat("g", 16<<20) + ":/home/longgecos:/bin/bash\n" +
		"toor:x:0:0:hidden root:/root:/bin/sh\n"
	_, err := users.ParseEtcPasswd(strings.NewReader(passwd))
	require.Error(t, err)
}

// 2026-10-01, day 20727 since the epoch.
var shadowNow = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func TestShadowAccountEnabled(t *testing.T) {
	// Every case except the ones on expiry 0 answers the same on Linux and on
	// illumos/Solaris.
	tests := []struct {
		name  string
		entry shadow.ShadowEntry
		want  bool
	}{
		{"password hash", shadow.ShadowEntry{Password: "$y$j9T$QXjPV7Jc.bjCoIJb5OGOB/$chdD"}, true},
		{"empty password (passwd -S NP)", shadow.ShadowEntry{Password: ""}, true},
		{"locked hash (usermod -L)", shadow.ShadowEntry{Password: "!$y$j9T$iv4pmtK8LnIZYySmm8biZ0$GkNB"}, false},
		{"locked without hash", shadow.ShadowEntry{Password: "!"}, false},
		{"no password, star", shadow.ShadowEntry{Password: "*"}, false},
		{"systemd style !*", shadow.ShadowEntry{Password: "!*"}, false},
		{"solaris *LK*", shadow.ShadowEntry{Password: "*LK*"}, false},
		{"expired 2020-01-01", shadow.ShadowEntry{Password: "$y$hash", ExpiryDates: "18262"}, false},
		{"expires today", shadow.ShadowEntry{Password: "$y$hash", ExpiryDates: "20727"}, false},
		{"expires tomorrow", shadow.ShadowEntry{Password: "$y$hash", ExpiryDates: "20728"}, true},
		// Synthetic: chage -E -1 empties the field, but a literal -1 means the same.
		{"expiry -1 means none", shadow.ShadowEntry{Password: "$y$hash", ExpiryDates: "-1"}, true},
		{"unparsable expiry ignored", shadow.ShadowEntry{Password: "$y$hash", ExpiryDates: "never"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, users.ShadowAccountEnabled(tc.entry, shadowNow, true), "linux")
			assert.Equal(t, tc.want, users.ShadowAccountEnabled(tc.entry, shadowNow, false), "solaris")
		})
	}

	// Measured: `chage -E 0 mqlt_expired` on Ubuntu 26.10 and CentOS Stream 9,
	// 2026-12-05, shadow `mqlt_expired:$6$...:20792:0:99999:7::0:`. su with
	// the right password answers "Your account has expired".
	expired := shadow.ShadowEntry{Password: "$6$cAt4CI0oZzdseu", ExpiryDates: "0"}
	assert.False(t, users.ShadowAccountEnabled(expired, shadowNow, true), "Linux-PAM: 0 is 1970-01-01")
	// Synthetic: illumos pam_unix_account checks sp_expire > 0, so 0 is no expiry.
	assert.True(t, users.ShadowAccountEnabled(expired, shadowNow, false), "illumos: 0 is no expiry")
}

// The expiry-0 rule follows the platform: Linux reads it as expired,
// Solaris (family unix, not linux) as no expiry.
func TestUnixUserManagerZeroExpiryByPlatform(t *testing.T) {
	data := &mock.TomlData{Files: map[string]*mock.MockFileData{
		// Measured: Ubuntu 26.10 and CentOS Stream 9 after `chage -E 0`, 2026-12-05.
		"/etc/passwd": {Content: "mqlt_expired:x:4006:4006::/home/mqlt_expired:/bin/bash\n"},
		"/etc/shadow": {Content: "mqlt_expired:$6$cAt4CI0oZzdseu:20792:0:99999:7::0:\n"},
	}}
	for _, tc := range []struct {
		families []string
		want     bool
	}{
		{[]string{"os", "unix", "linux", "redhat"}, false},
		{[]string{"os", "unix"}, true}, // Synthetic: Solaris
	} {
		conn, err := mock.New(0, &inventory.Asset{
			Platform: &inventory.Platform{Family: tc.families},
		}, mock.WithData(data))
		require.NoError(t, err)
		m, err := users.ResolveManager(conn)
		require.NoError(t, err)
		list, err := m.List()
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.False(t, list[0].EnabledUnknown, tc.families)
		assert.Equal(t, tc.want, list[0].Enabled, tc.families)
	}
}

func TestApplyShadowEnabledUnreadableShadow(t *testing.T) {
	// Measured: Ubuntu 27.04 (daily, 2026-12-10), /etc/shadow 0640
	// root:shadow, opened by a user outside the shadow group.
	readErr := &fs.PathError{Op: "open", Path: "/etc/shadow", Err: fs.ErrPermission}
	list := []*users.User{{Name: "root"}, {Name: "alice"}}
	users.ApplyShadowEnabled(list, nil, readErr, shadowNow, true)
	for _, u := range list {
		assert.True(t, u.EnabledUnknown, u.Name)
		assert.False(t, u.Enabled, u.Name)
		assert.ErrorIs(t, u.EnabledErr, fs.ErrPermission, u.Name)
	}
}

func TestUnixUserManagerEnabledFromShadow(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Family: []string{"os", "unix", "linux", "debian", "ubuntu"}},
	}, mock.WithPath("./testdata/ubuntu2404_shadow.toml"))
	require.NoError(t, err)
	m, err := users.ResolveManager(conn)
	require.NoError(t, err)

	list, err := m.List()
	require.NoError(t, err)
	got := map[string]*users.User{}
	for _, u := range list {
		got[u.Name] = u
	}
	require.Len(t, got, 8)

	for name, want := range map[string]bool{
		"root":            false,
		"systemd-network": false,
		"ubuntu":          false,
		"mqlt_bash":       true,
		"mqlt_locked":     false,
		"mqlt_nopw":       true,
		"mqlt_expire":     false,
	} {
		assert.False(t, got[name].EnabledUnknown, name)
		assert.Equal(t, want, got[name].Enabled, name)
	}

	// An account with no shadow entry (directory service) is unknown, and
	// not a failed read.
	assert.True(t, got["ldapuser"].EnabledUnknown)
	assert.NoError(t, got["ldapuser"].EnabledErr)
}

func TestUnixUserManagerNoShadowIsUnknown(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Family: []string{"os", "unix", "linux", "debian"}},
	}, mock.WithPath("./testdata/debian.toml"))
	require.NoError(t, err)
	m, err := users.ResolveManager(conn)
	require.NoError(t, err)

	list, err := m.List()
	require.NoError(t, err)
	require.NotEmpty(t, list)
	for _, u := range list {
		assert.True(t, u.EnabledUnknown, u.Name)
	}
}

func TestUnixUserManagerEnabledFromMasterPasswd(t *testing.T) {
	bsd := &inventory.Asset{Platform: &inventory.Platform{Name: "freebsd", Family: []string{"bsd", "unix", "os"}}}
	// Measured: FreeBSD 15.2, 2026-12-31, hashes replaced.
	files := map[string]*mock.MockFileData{
		"/etc/passwd": {Content: `toor:*:0:0:Bourne-again Superuser:/root:
expd:*:1005:1006:User &:/home/expd:/bin/sh
nopw:*:1006:1007:User &:/home/nopw:/bin/sh
lockh:*:1007:1008:User &:/home/lockh:/bin/sh
okpw:*:1008:1009:User &:/home/okpw:/bin/sh
later:*:1009:1010:User &:/home/later:/bin/sh
ldapuser:*:5000:5000:User &:/home/ldapuser:/bin/sh
`},
		// Synthetic: the expiry of later is in the year 9999, and ldapuser has
		// no entry; no target showed this.
		"/etc/master.passwd": {Content: `# comment
toor:*:0:0::0:0:Bourne-again Superuser:/root:
expd:$6$hash:1005:1006::0:1767225600:User &:/home/expd:/bin/sh
nopw::1006:1007::0:0:User &:/home/nopw:/bin/sh
lockh:*LOCKED*$6$hash:1007:1008::0:0:User &:/home/lockh:/bin/sh
okpw:$6$hash:1008:1009::0:0:User &:/home/okpw:/bin/sh
later:$6$hash:1009:1010::0:253402300799:User &:/home/later:/bin/sh
`},
	}
	conn, err := mock.New(0, bsd, mock.WithData(&mock.TomlData{Files: files}))
	require.NoError(t, err)
	m, err := users.ResolveManager(conn)
	require.NoError(t, err)
	list, err := m.List()
	require.NoError(t, err)

	want := map[string]bool{"toor": false, "expd": false, "nopw": true, "lockh": false, "okpw": true, "later": true}
	require.Len(t, list, len(want)+1)
	for _, u := range list {
		if u.Name == "ldapuser" {
			assert.True(t, u.EnabledUnknown)
			assert.NoError(t, u.EnabledErr)
			continue
		}
		assert.False(t, u.EnabledUnknown, u.Name)
		assert.Equal(t, want[u.Name], u.Enabled, u.Name)
	}

	// Without the file the state is unknown, and the reason is kept.
	delete(files, "/etc/master.passwd")
	conn, err = mock.New(0, bsd, mock.WithData(&mock.TomlData{Files: files}))
	require.NoError(t, err)
	m, err = users.ResolveManager(conn)
	require.NoError(t, err)
	list, err = m.List()
	require.NoError(t, err)
	for _, u := range list {
		assert.True(t, u.EnabledUnknown, u.Name)
		assert.Error(t, u.EnabledErr, u.Name)
	}
}

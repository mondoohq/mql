// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/utils/syncx"
)

// A bare `crontab.entry` leaves `file` unset, so id() must report the missing
// file rather than dereferencing a nil *mqlFile.
func TestCrontabEntryID(t *testing.T) {
	e := &mqlCrontabEntry{}
	// GetFile short-circuits on an already-resolved field, so mark it set with a
	// nil value -- the shape the runtime produces for a bare entry.
	e.File.State = plugin.StateIsSet | plugin.StateIsNull

	id, err := e.id()
	require.Error(t, err)
	assert.Empty(t, id)
	assert.Contains(t, err.Error(), "missing file")
}

// SUSE stores per-user crontabs in /var/spool/cron/tabs, one directory below
// the RHEL location that was already scanned. Walking both layouts must find
// root's crontab exactly once, and the tabs directory itself must never be
// reported as a user named "tabs" while /var/spool/cron is walked.
func TestCollectUserCrontabFilesSUSE(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/var/spool/cron/tabs", 0o700))
	require.NoError(t, afs.WriteFile("/var/spool/cron/tabs/root",
		[]byte("0 5 * * * /usr/sbin/aide --check\n"), 0o600))

	got, err := collectUserCrontabFiles(afs, userCrontabDirs, cronFlavorDefault)
	require.NoError(t, err)

	assert.Equal(t, []userCrontabFile{
		{user: "root", path: "/var/spool/cron/tabs/root"},
	}, got)
}

// The other distro layouts keep working, and the editor / backup droppings
// that live beside a real crontab are not users.
func TestCollectUserCrontabFiles(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for _, path := range []string{
		"/var/spool/cron/crontabs/alice",
		"/var/spool/cron/crontabs/.hidden",
		"/var/spool/cron/crontabs/alice~",
		"/var/spool/cron/crontabs/alice.bak",
		"/var/spool/cron/bob",
		"/usr/lib/cron/tabs/carol",
	} {
		require.NoError(t, afs.WriteFile(path, []byte("@daily /bin/true\n"), 0o600))
	}

	got, err := collectUserCrontabFiles(afs, userCrontabDirs, cronFlavorDefault)
	require.NoError(t, err)

	// Directory order, then file name order within a directory.
	assert.Equal(t, []userCrontabFile{
		{user: "alice", path: "/var/spool/cron/crontabs/alice"},
		{user: "bob", path: "/var/spool/cron/bob"},
		{user: "carol", path: "/usr/lib/cron/tabs/carol"},
	}, got)
}

// FreeBSD's cron(8) reads per-user crontabs from /var/cron/tabs and package
// crontabs from /usr/local/etc/cron.d, next to /etc/crontab and /etc/cron.d.
// All four must be reported, and root's per-user crontab must carry the file
// name as its user.
func TestCrontabFreeBSD(t *testing.T) {
	fixturePath, err := filepath.Abs("testdata/crontab_freebsd.toml")
	require.NoError(t, err)

	asset := &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "freebsd",
			Family: []string{"bsd", "unix"},
		},
	}
	conn, err := mock.New(0, asset, mock.WithPath(fixturePath))
	require.NoError(t, err)

	runtime := &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
	raw, err := CreateResource(runtime, "crontab", nil)
	require.NoError(t, err)
	c := raw.(*mqlCrontab)

	files := c.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.ElementsMatch(t, []string{
		"/etc/crontab",
		"/etc/cron.d/at",
		"/usr/local/etc/cron.d/pkg-backup",
		"/var/cron/tabs/root",
	}, paths)

	entries := c.GetEntries()
	require.NoError(t, entries.Error)
	var rootAide bool
	for _, e := range entries.Data {
		entry := e.(*mqlCrontabEntry)
		if entry.Command.Data == "/usr/local/sbin/aide --check" {
			rootAide = entry.User.Data == "root"
		}
	}
	assert.True(t, rootAide, "root's /var/cron/tabs entry must be reported as user root")
}

// A host with no spool directories at all (a stripped container image) yields
// nothing rather than erroring the whole crontab.entries walk.
func TestCollectUserCrontabFilesMissingDirs(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	got, err := collectUserCrontabFiles(afs, userCrontabDirs, cronFlavorDefault)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Which /etc/cron.d names each cron runs. The cronie cases were checked
// against crond on RHEL 7, RHEL 9 and Fedora 44: every file got a
// `* * * * *` job touching a marker, and the markers that appeared are the
// "runs" rows. Before, the Debian-style skip list was applied everywhere, so
// a job in /etc/cron.d/x.bak that cronie runs every minute was not reported.
func TestCronDFileIsSkipped(t *testing.T) {
	tests := []struct {
		name   string
		cronie bool // skipped by cronie
		debian bool // skipped by Debian cron
	}{
		{"0hourly", false, false},
		{"g04p_ok", false, false},
		{"php-sessionclean", false, false},
		{"g04p.bak", false, true},
		{"g04p.dpkg-old", false, true},
		{"g04p.swp", false, true},
		{"g04p.dotted", false, true},
		{".g04phidden", true, true},
		{"g04p~", true, true},
		{"#g04p", true, true},
		{"g04p.rpmsave", true, true},
		{"g04p.rpmnew", true, true},
		{"g04p.rpmorig", true, true},
	}
	for _, tt := range tests {
		assert.Equalf(t, tt.cronie, cronDFileIsSkipped(tt.name, cronFlavorCronie), "cronie %q", tt.name)
		assert.Equalf(t, tt.debian, cronDFileIsSkipped(tt.name, cronFlavorDebian), "debian %q", tt.name)
	}

	// platforms with neither keep the previous list
	assert.True(t, cronDFileIsSkipped("x.bak", cronFlavorDefault))
	assert.False(t, cronDFileIsSkipped("x.conf", cronFlavorDefault))
}

// Debian's cron skips a system crontab that is group or other writable
// ("INSECURE MODE") or not owned by root ("WRONG FILE OWNER"), whatever its
// name. Modes and owners are the Debian 13 fixtures cron refused live.
func TestDebianCronRefuses(t *testing.T) {
	info := func(mode os.FileMode, uid int64) shared.FileInfoDetails {
		return shared.FileInfoDetails{Mode: shared.FileModeDetails{FileMode: mode}, Uid: uid}
	}
	assert.False(t, debianCronRefuses(info(0o644, 0)), "g04")
	assert.False(t, debianCronRefuses(info(0o600, 0)))
	assert.True(t, debianCronRefuses(info(0o664, 0)), "g04badmode")
	assert.True(t, debianCronRefuses(info(0o646, 0)), "other writable")
	assert.True(t, debianCronRefuses(info(0o644, 1000)), "g04notroot")
	// a symlink is judged by the root-owned 0644 file it points to (g04symlink, loaded)
	assert.False(t, debianCronRefuses(info(os.ModeSymlink|0o644, 0)), "g04symlink")
	// an owner the connection could not read is not a wrong owner
	assert.False(t, debianCronRefuses(info(0o644, -1)))
}

// On Debian, crontab leaves out the cron.d files cron refuses for their mode
// or owner, and keeps the ones it loads.
func TestCrontabDebianRefusedModes(t *testing.T) {
	fixturePath, err := filepath.Abs("testdata/crontab_debian_modes.toml")
	require.NoError(t, err)

	asset := &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "debian",
			Family: []string{"debian", "linux", "unix", "os"},
		},
	}
	conn, err := mock.New(0, asset, mock.WithPath(fixturePath))
	require.NoError(t, err)

	runtime := &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
	raw, err := CreateResource(runtime, "crontab", nil)
	require.NoError(t, err)
	c := raw.(*mqlCrontab)

	files := c.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.ElementsMatch(t, []string{
		"/etc/crontab",
		"/etc/cron.d/g04",
		"/etc/cron.d/g04-ok_name",
	}, paths)
}

func TestCronFlavorOf(t *testing.T) {
	platform := func(family ...string) *inventory.Asset {
		return &inventory.Asset{Platform: &inventory.Platform{Family: family}}
	}
	assert.Equal(t, cronFlavorCronie, cronFlavorOf(platform("redhat", "linux", "unix", "os")))
	assert.Equal(t, cronFlavorCronie, cronFlavorOf(platform("suse", "linux", "unix", "os")))
	assert.Equal(t, cronFlavorDebian, cronFlavorOf(platform("debian", "linux", "unix", "os")))
	assert.Equal(t, cronFlavorDefault, cronFlavorOf(platform("bsd", "unix", "os")))
	assert.Equal(t, cronFlavorDefault, cronFlavorOf(nil))

	// Amazon Linux 2, 2023 and 2027 run cronie but are detected outside the
	// redhat family
	amazon := platform("linux", "unix", "os")
	amazon.Platform.Name = "amazonlinux"
	assert.Equal(t, cronFlavorCronie, cronFlavorOf(amazon))
	other := platform("linux", "unix", "os")
	other.Platform.Name = "alpine"
	assert.Equal(t, cronFlavorDefault, cronFlavorOf(other))

	solaris := platform("unix", "os")
	solaris.Platform.Name = "solaris"
	assert.Equal(t, cronFlavorSolaris, cronFlavorOf(solaris))
}

// Synthetic: a Linux asset probes only the directories a Linux cron reads;
// other platforms, and an unknown one, keep every directory.
func TestCronSearchDirs(t *testing.T) {
	asset := func(family ...string) *inventory.Asset {
		return &inventory.Asset{Platform: &inventory.Platform{Family: family}}
	}

	system, user := cronSearchDirs(asset("debian", "linux", "unix", "os"))
	assert.Equal(t, []string{"/etc/cron.d"}, system)
	assert.Equal(t, []string{"/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/var/spool/cron"}, user)

	for _, a := range []*inventory.Asset{asset("bsd", "unix", "os"), asset("darwin", "bsd", "unix", "os"), asset(), nil} {
		system, user := cronSearchDirs(a)
		assert.Equal(t, []string{"/etc/cron.d", "/usr/local/etc/cron.d"}, system)
		assert.Equal(t, []string{
			"/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/var/spool/cron",
			"/usr/lib/cron/tabs", "/var/cron/tabs",
		}, user)
	}
}

// A non-root scan on RHEL cannot list /var/spool/cron (0700). With structured
// errors that is a refusal, not a host without user crontabs; without them it
// keeps the v13 skip.
func TestCollectUserCrontabFilesUnlistableSpool(t *testing.T) {
	fs := newUnlistableFs(t, []string{"/var/spool/cron/root"}, "/var/spool/cron")
	afs := &afero.Afero{Fs: fs}

	withStructuredErrors(t, true)
	_, err := collectUserCrontabFiles(afs, userCrontabDirs, cronFlavorDefault)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	withStructuredErrors(t, false)
	got, err := collectUserCrontabFiles(afs, userCrontabDirs, cronFlavorDefault)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// cronie refuses a system crontab unless (mode & 07533) == 0400 and root owns
// it. Modes and owners are the SLES 15 fixtures cron refused or loaded live.
func TestCronieRefuses(t *testing.T) {
	info := func(mode os.FileMode, uid int64) shared.FileInfoDetails {
		return shared.FileInfoDetails{Mode: shared.FileModeDetails{FileMode: mode}, Uid: uid}
	}
	assert.False(t, cronieRefuses(info(0o644, 0)), "g04")
	assert.False(t, cronieRefuses(info(0o600, 0)), "SUSE /etc/crontab")
	assert.False(t, cronieRefuses(info(0o400, 0)))
	assert.True(t, cronieRefuses(info(0o664, 0)), "g04badmode")
	assert.True(t, cronieRefuses(info(0o666, 0)), "g04worldw")
	assert.True(t, cronieRefuses(info(0o755, 0)), "g04exec: any execute bit")
	assert.True(t, cronieRefuses(info(0o744, 0)), "owner execute")
	assert.True(t, cronieRefuses(info(0o200, 0)), "owner cannot read")
	assert.True(t, cronieRefuses(info(os.ModeSetuid|0o644, 0)), "setuid")
	assert.True(t, cronieRefuses(info(0o644, 1000)), "g04notroot")
	// a symlink is judged by the root-owned 0644 file it points to (g04symlink, loaded)
	assert.False(t, cronieRefuses(info(os.ModeSymlink|0o644, 0)), "g04symlink")
	assert.False(t, cronieRefuses(info(0o644, -1)), "unknown owner")
}

func newCrontabOnFixture(t *testing.T, fixture string, family []string, wrap func(afero.Fs) afero.Fs) *mqlCrontab {
	t.Helper()
	fixturePath, err := filepath.Abs(fixture)
	require.NoError(t, err)
	asset := &inventory.Asset{Platform: &inventory.Platform{Name: family[0], Family: family}}
	mc, err := mock.New(0, asset, mock.WithPath(fixturePath))
	require.NoError(t, err)
	var conn shared.Connection = mc
	if wrap != nil {
		conn = &fsWrapConn{Connection: mc, fs: wrap(mc.FileSystem())}
	}
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	raw, err := CreateResource(runtime, "crontab", nil)
	require.NoError(t, err)
	return raw.(*mqlCrontab)
}

// fsWrapConn serves a connection's files through another filesystem, such as
// one that refuses some reads the way they are refused to a non-root scan.
type fsWrapConn struct {
	shared.Connection
	fs afero.Fs
}

func (c *fsWrapConn) FileSystem() afero.Fs { return c.fs }

// On SUSE, crontab reports the files cronie loads (names, mode and owner)
// and reads the "-" no-syslog prefix of /etc/crontab's run-crons line.
func TestCrontabSUSECronie(t *testing.T) {
	c := newCrontabOnFixture(t, "testdata/crontab_suse_cronie.toml", []string{"sles", "suse", "linux", "unix", "os"}, nil)

	files := c.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.ElementsMatch(t, []string{
		"/etc/crontab",
		"/etc/cron.d/g04",
		"/etc/cron.d/g04.bak",
		"/etc/cron.d/g04.dotted",
		"/etc/cron.d/g04.dpkg-old",
		"/etc/cron.d/g04-ok_name",
	}, paths)

	entries := c.GetEntries()
	require.NoError(t, entries.Error)
	minutes := map[string]string{}
	for _, e := range entries.Data {
		entry := e.(*mqlCrontabEntry)
		minutes[entry.Command.Data] = entry.Minute.Data
	}
	assert.Equal(t, "*/15", minutes["test -x /usr/lib/cron/run-crons && /usr/lib/cron/run-crons >/dev/null 2>&1"])
	assert.Equal(t, "*/10", minutes["/usr/bin/true g04-nolog"])
}

// On Amazon Linux, which is not in the redhat family, crontab still reports
// the files cronie loads and reads its "-" no-syslog prefix.
func TestCrontabAmazonLinuxCronie(t *testing.T) {
	c := newCrontabOnFixture(t, "testdata/crontab_amazonlinux_cronie.toml", []string{"amazonlinux", "linux", "unix", "os"}, nil)

	files := c.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.ElementsMatch(t, []string{
		"/etc/crontab",
		"/etc/cron.d/0hourly",
		"/etc/cron.d/g04m.bak",
		"/etc/cron.d/g04m.dpkg-old",
		"/etc/cron.d/g04m_ok",
		"/etc/cron.d/g04mnolog",
	}, paths)

	entries := c.GetEntries()
	require.NoError(t, entries.Error)
	minutes := map[string]string{}
	for _, e := range entries.Data {
		entry := e.(*mqlCrontabEntry)
		minutes[entry.Command.Data] = entry.Minute.Data
	}
	assert.Equal(t, "*", minutes["touch /var/tmp/g04cron/nolog"])
}

// SUSE's /etc/crontab is 0600. A non-root scan cannot read it: with
// structured errors that is a refusal, not a crontab without entries; without
// them the v13 skip stays.
func TestCrontabUnreadableSystemCrontab(t *testing.T) {
	deny := func(paths ...string) func(afero.Fs) afero.Fs {
		return func(fs afero.Fs) afero.Fs {
			d := map[string]bool{}
			for _, p := range paths {
				d[p] = true
			}
			return &unlistableFs{Fs: fs, denied: d}
		}
	}
	suse := []string{"sles", "suse", "linux", "unix", "os"}

	for _, denied := range []string{"/etc/crontab", "/etc/cron.d/g04", "/etc/cron.d"} {
		withStructuredErrors(t, true)
		c := newCrontabOnFixture(t, "testdata/crontab_suse_cronie.toml", suse, deny(denied))
		entries := c.GetEntries()
		require.Error(t, entries.Error, denied)
		assert.True(t, errors.Is(entries.Error, llx.ErrForbidden), denied)
		assert.Contains(t, entries.Error.Error(), denied)

		withStructuredErrors(t, false)
		c = newCrontabOnFixture(t, "testdata/crontab_suse_cronie.toml", suse, deny(denied))
		entries = c.GetEntries()
		require.NoError(t, entries.Error, denied)
		assert.NotEmpty(t, entries.Data, denied)
	}
}

// linkFs answers ReadlinkIfPossible from a fixed table, the way a local or
// container filesystem reads a symlink.
type linkFs struct {
	afero.Fs
	links map[string]string
}

func (fs *linkFs) ReadlinkIfPossible(name string) (string, error) {
	if target, ok := fs.links[name]; ok {
		return target, nil
	}
	return "", &os.PathError{Op: "readlink", Path: name, Err: errors.New("invalid argument")}
}

func withLinks(links map[string]string) func(afero.Fs) afero.Fs {
	return func(fs afero.Fs) afero.Fs { return &linkFs{Fs: fs, links: links} }
}

func crontabFilePaths(t *testing.T, c *mqlCrontab) []string {
	t.Helper()
	files := c.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	return paths
}

func TestIsBusyboxLinkTarget(t *testing.T) {
	// Measured: /usr/sbin/crond on Alpine 3.20 to 3.25, 2026-12-05
	assert.True(t, isBusyboxLinkTarget("/bin/busybox"))
	// Synthetic: a relative applet link; no target showed this.
	assert.True(t, isBusyboxLinkTarget("../../bin/busybox"))
	// Synthetic: links to another daemon; no target showed this.
	assert.False(t, isBusyboxLinkTarget("/usr/sbin/cronie"))
	assert.False(t, isBusyboxLinkTarget("/bin/busybox-extras"))
}

func TestUserCrontabNameIsSkipped(t *testing.T) {
	// Measured: Alpine 3.21 and 3.25 /etc/crontabs, 2026-12-05. BusyBox crond
	// skips names with a dot; other crons read cron.update as a user's crontab.
	assert.True(t, userCrontabNameIsSkipped("cron.update", cronFlavorBusybox))
	assert.False(t, userCrontabNameIsSkipped("alpine", cronFlavorBusybox))
	assert.False(t, userCrontabNameIsSkipped("cron.update", cronFlavorDefault))
	// Synthetic: dotfiles and backups are skipped by every flavor.
	assert.True(t, userCrontabNameIsSkipped(".hidden", cronFlavorDefault))
	assert.True(t, userCrontabNameIsSkipped("alice~", cronFlavorCronie))
	// Measured: Oracle Solaris 11.4.86, 2026-12-05. crontab(1) writes opc.au
	// beside opc's crontab; cron does not read it.
	assert.True(t, userCrontabNameIsSkipped("opc.au", cronFlavorSolaris))
	assert.False(t, userCrontabNameIsSkipped("opc", cronFlavorSolaris))
	assert.False(t, userCrontabNameIsSkipped("opc.au", cronFlavorDefault))
}

// Solaris cron reads only /var/spool/cron/crontabs/<user>: the access control
// and queue files in /etc/cron.d and the crontab(1) audit records are not
// crontabs.
func TestCrontabSolaris(t *testing.T) {
	// Measured: Oracle Solaris 11.4.86, 2026-12-05
	c := newCrontabOnFixture(t, "testdata/crontab_solaris.toml", []string{"solaris", "unix", "os"}, nil)
	assert.ElementsMatch(t, []string{
		"/var/spool/cron/crontabs/adm",
		"/var/spool/cron/crontabs/opc",
		"/var/spool/cron/crontabs/root",
	}, crontabFilePaths(t, c))

	entries := c.GetEntries()
	require.NoError(t, entries.Error)
	users := map[string]int{}
	for _, e := range entries.Data {
		users[e.(*mqlCrontabEntry).User.Data]++
	}
	assert.Equal(t, map[string]int{"opc": 2, "root": 2}, users)
}

// On Alpine, BusyBox crond reads only the per-user crontabs: /etc/crontab,
// /etc/cron.d and the cron.update signal file are not jobs it runs.
func TestCrontabAlpineBusybox(t *testing.T) {
	alpine := []string{"alpine", "linux", "unix", "os"}

	// Measured: Alpine 3.21, /usr/sbin/crond -> /bin/busybox, 2026-12-05
	c := newCrontabOnFixture(t, "testdata/crontab_alpine_busybox.toml", alpine,
		withLinks(map[string]string{crondPath: "/bin/busybox"}))
	// Synthetic: bob's crontab is owned by bob, which BusyBox crond refuses
	assert.ElementsMatch(t, []string{
		"/var/spool/cron/crontabs/alpine",
		"/var/spool/cron/crontabs/root",
	}, crontabFilePaths(t, c))
	entries := c.GetEntries()
	require.NoError(t, entries.Error)
	assert.Len(t, entries.Data, 7)

	// Synthetic: cronie or dcron installed in place of the applet, which reads
	// /etc/crontab and /etc/cron.d; no target showed this.
	c = newCrontabOnFixture(t, "testdata/crontab_alpine_busybox.toml", alpine, withLinks(nil))
	assert.ElementsMatch(t, []string{
		"/etc/crontab",
		"/etc/cron.d/g04",
		"/var/spool/cron/crontabs/alpine",
		"/var/spool/cron/crontabs/bob",
		"/var/spool/cron/crontabs/cron.update",
		"/var/spool/cron/crontabs/root",
	}, crontabFilePaths(t, c))
}

// Measured: /etc/cron.d/g04 and /etc/cron.d/g04-ok_name on Ubuntu 26.10 (cron
// 3.0pl1-209ubuntu1) and CentOS Stream 10 (cronie 1.7.0), 2026-12-05. Debian's
// cron logged "Error: bad minute; while reading /etc/cron.d/g04" and ran
// nothing from the file; cronie reads the "-" as its no-syslog prefix and ran
// the file's marker job every minute.
const g04CronD = `# g04 cron.d
SHELL=/bin/bash
MAILTO=root
*/5 * * * * root /usr/bin/true g04-a
0 3 1-15 1,6 mon-fri nobody /usr/bin/echo "g04 b" > /dev/null 2>&1
@reboot root /usr/bin/true g04-reboot
@daily root /usr/bin/true g04-daily
-*/10 * * * * root /usr/bin/true g04-nolog
* * * * * root /usr/bin/touch /var/tmp/g04cron/g04
`

func TestCrontabDebianSyntaxErrorIgnoresFile(t *testing.T) {
	files := map[string]string{
		"/etc/crontab":            "",
		"/etc/cron.d/g04":         g04CronD,
		"/etc/cron.d/g04-ok_name": "* * * * * root /usr/bin/touch /var/tmp/g04cron/okname\n",
	}

	c := newCrontabOnMemFs(t, []string{"ubuntu", "debian", "linux", "unix", "os"}, files, nil)
	assert.Equal(t, []string{"/usr/bin/touch /var/tmp/g04cron/okname"}, crontabCommands(t, c))
	assert.ElementsMatch(t, []string{"/etc/crontab", "/etc/cron.d/g04-ok_name"}, crontabFilePaths(t, c))

	c = newCrontabOnMemFs(t, []string{"centos", "redhat", "linux", "unix", "os"}, files, nil)
	assert.Len(t, crontabCommands(t, c), 7)
	assert.ElementsMatch(t, []string{"/etc/crontab", "/etc/cron.d/g04", "/etc/cron.d/g04-ok_name"}, crontabFilePaths(t, c))
}

// execLookup reports the paths in executables as executable files, the way
// executableLookup answers for a host that has exactly those.
func execLookup(executables ...string) func(string) (bool, error) {
	set := map[string]bool{}
	for _, e := range executables {
		set[e] = true
	}
	return func(p string) (bool, error) { return set[p], nil }
}

func TestFirstExecutable(t *testing.T) {
	executables := []string{
		"/usr/local/bin/backup",
		"/usr/bin/report",
		"/usr/bin/cmd",
		"/opt/bin/cmd",
		"/usr/bin/logrotate",
	}
	tests := []struct {
		name    string
		path    []string
		command string
		want    string
	}{
		// Measured: Ubuntu 24.04.5 LTS, /etc/cron.d/e2scrub_all from
		// e2fsprogs 1.47.0-2.4~exp1ubuntu4.1, read with cat, 2026-12-08.
		{
			name:    "e2scrub_all cron.d guard and assignment",
			command: "test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron",
			want:    "/usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron",
		},
		{
			name:    "e2scrub_all cron.d second line",
			command: "test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r",
			want:    "/sbin/e2scrub_all",
		},
		// Measured: Ubuntu 24.04.5 LTS, /etc/cron.d/php, read with cat,
		// 2026-12-08. The guard is followed by an if, which names no file.
		{
			name:    "php sessionclean guard then if",
			command: "[ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi",
			want:    "",
		},

		// Synthetic: the Debian and Ubuntu /etc/crontab lines (cron is not
		// installed on the measured host, so these are typed from the
		// package's default file).
		{name: "cd then run-parts", command: "cd / && run-parts --report /etc/cron.hourly", want: "/etc/cron.hourly"},
		{name: "anacron guard with subshell", command: "test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )", want: ""},
		{name: "anacron guard with group", command: "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }", want: ""},

		// Synthetic: absolute paths and PATH lookup.
		{name: "absolute path", command: "/opt/fb/backup.sh", want: "/opt/fb/backup.sh"},
		{name: "absolute path with redirections", command: "/opt/fb/backup.sh >/dev/null 2>&1", want: "/opt/fb/backup.sh"},
		{name: "quoted path with a space", command: `"/opt/my app/run" now`, want: "/opt/my app/run"},
		{name: "bare name in crontab PATH", path: []string{"/usr/local/bin"}, command: "backup", want: "/usr/local/bin/backup"},
		{name: "bare name in a later PATH entry", path: []string{"/usr/local/bin", "/usr/bin"}, command: "report --all", want: "/usr/bin/report"},
		{name: "bare name in the cron default PATH", command: "logrotate /etc/logrotate.conf", want: "/usr/bin/logrotate"},
		{name: "bare name found nowhere is reported in the first PATH directory", path: []string{"/usr/local/bin", "/usr/bin"}, command: "missing", want: "/usr/local/bin/missing"},
		{name: "relative PATH entry before the match", path: []string{".", "/usr/bin"}, command: "report", want: ""},
		{name: "assignment prefix", command: "FOO=1 cmd", want: "/usr/bin/cmd"},
		{name: "PATH assignment prefix changes the lookup", command: "PATH=/opt/bin cmd", want: "/opt/bin/cmd"},
		{name: "assignment from a variable", command: "FOO=$BAR cmd", want: ""},
		{name: "assignment only", command: "FOO=1", want: ""},

		// Synthetic: relative paths and cd.
		{name: "cd then relative path", command: "cd /x && ./y", want: "/x/y"},
		{name: "cd then relative path after ;", command: "cd /x; ./y", want: ""},
		{name: "cd to a relative directory", command: "cd x && ./y", want: ""},
		{name: "relative path", command: "./y", want: ""},
		{name: "relative path with a directory", command: "bin/y", want: ""},

		// Synthetic: run-parts.
		{name: "run-parts", command: "run-parts /etc/cron.daily", want: "/etc/cron.daily"},
		{name: "run-parts by absolute path with options", command: "/bin/run-parts --lsbsysinit -a start /etc/cron.weekly", want: "/etc/cron.weekly"},
		{name: "run-parts --test runs nothing", command: "run-parts --test /etc/cron.daily", want: ""},
		{name: "run-parts relative directory", command: "run-parts cron.daily", want: ""},

		// Synthetic: shells.
		{name: "sh -c", command: "sh -c '/opt/a.sh --flag'", want: "/opt/a.sh"},
		{name: "bash -lc with double quotes", command: `/bin/bash -lc "/opt/b.sh"`, want: "/opt/b.sh"},
		{name: "sh -c with a bare name", command: "sh -c 'report'", want: "/usr/bin/report"},
		{name: "bash with a script", command: "bash /opt/c.sh arg", want: "/opt/c.sh"},
		{name: "bash with a relative script", command: "bash c.sh", want: ""},
		{name: "sh -c with a variable", command: `sh -c "$CMD"`, want: ""},
		{name: "sh -o option", command: "sh -o errexit /opt/c.sh", want: ""},

		// Synthetic: shell constructs that name no file.
		{name: "variable", command: "$HOME/bin/x", want: ""},
		{name: "braced variable", command: "${X}/run", want: ""},
		{name: "command substitution", command: "$(which x)", want: ""},
		{name: "backquotes", command: "`which x`", want: ""},
		{name: "subshell", command: "(cd /x && ./y)", want: ""},
		{name: "group", command: "{ /usr/bin/x; }", want: ""},
		{name: "if", command: "if true; then /x; fi", want: ""},
		{name: "tilde", command: "~/bin/x", want: ""},
		{name: "glob", command: "/opt/x[12]", want: ""},
		{name: "builtin", command: "echo hi", want: ""},
		{name: "test without a following command", command: "test -x /usr/bin/x", want: ""},
		{name: "redirection before the command", command: ">/tmp/log /usr/bin/x", want: ""},
		{name: "unclosed quote", command: "'/usr/bin/x", want: ""},
		{name: "empty", command: "", want: ""},
		{name: "comment", command: "# /usr/bin/x", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.path
			if p == nil {
				p = cronDefaultPath
			}
			r := execResolver{path: p, lookup: execLookup(executables...)}
			got, err := r.firstExecutable(tt.command)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// Synthetic: a PATH directory the scan may not search is an error, since the
// file may be there.
func TestFirstExecutableForbiddenLookup(t *testing.T) {
	r := execResolver{
		path: []string{"/usr/bin"},
		lookup: func(p string) (bool, error) {
			return false, llx.Forbidden(errors.New("cannot look up " + p))
		},
	}
	_, err := r.firstExecutable("report")
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

func TestCronShellCommand(t *testing.T) {
	// Synthetic: cron hands the shell the command up to the first unescaped
	// %, and \% is a literal %.
	assert.Equal(t, "/usr/bin/mail root", cronShellCommand("/usr/bin/mail root%hello%world"))
	assert.Equal(t, "/bin/date +%Y-%m-%d", cronShellCommand(`/bin/date +\%Y-\%m-\%d`))
	assert.Equal(t, "/usr/bin/x", cronShellCommand("/usr/bin/x"))
}

func TestCronSearchPath(t *testing.T) {
	// Synthetic
	assert.Equal(t, []string{"/usr/bin", "/bin"}, cronSearchPath(""))
	assert.Equal(t, []string{"/usr/local/bin", ".", "/usr/bin"}, cronSearchPath("/usr/local/bin::/usr/bin"))
}

func TestExecutableLookup(t *testing.T) {
	// Synthetic: what the shell would run from a PATH directory
	mfs := afero.NewMemMapFs()
	writeMemFSFile(t, mfs, "/usr/bin/run", []byte("#!/bin/sh\n"))
	require.NoError(t, mfs.Chmod("/usr/bin/run", 0o755))
	writeMemFSFile(t, mfs, "/usr/bin/data", []byte("x"))
	require.NoError(t, mfs.MkdirAll("/usr/bin/dir", 0o755))

	lookup := executableLookup(mfs)
	for p, want := range map[string]bool{
		"/usr/bin/run":     true,
		"/usr/bin/data":    false, // no execute bit
		"/usr/bin/dir":     false, // a directory
		"/usr/bin/missing": false,
		"/nope/x":          false,
	} {
		got, err := lookup(p)
		require.NoError(t, err, p)
		assert.Equal(t, want, got, p)
	}

	denied := executableLookup(&unstatableFs{Fs: mfs, denied: map[string]bool{"/usr/bin/run": true}})
	_, err := denied("/usr/bin/run")
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

// unstatableFs refuses to stat the denied paths, as a directory without
// search permission does for the files in it.
type unstatableFs struct {
	afero.Fs
	denied map[string]bool
}

func (f *unstatableFs) Stat(name string) (os.FileInfo, error) {
	if f.denied[name] {
		return nil, &os.PathError{Op: "stat", Path: name, Err: os.ErrPermission}
	}
	return f.Fs.Stat(name)
}

// The PATH a crontab sets reaches commandFile, only for the entries after it.
func TestCrontabEntryCommandFile(t *testing.T) {
	// Synthetic: a Debian system crontab with PATH set between two entries
	mfs := afero.NewMemMapFs()
	writeMemFSFile(t, mfs, "/etc/crontab", []byte(
		"SHELL=/bin/sh\n"+
			"1 * * * * root backup\n"+
			"PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"+
			"2 * * * * root backup --full\n"+
			"3 * * * * root cd / && run-parts --report /etc/cron.hourly\n"+
			"4 * * * * root echo hi\n"))
	writeMemFSFile(t, mfs, "/usr/local/bin/backup", []byte("#!/bin/sh\n"))
	require.NoError(t, mfs.Chmod("/usr/local/bin/backup", 0o755))
	runtime := memFSRuntimeOn(t, mfs, &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}})

	raw, err := CreateResource(runtime, "crontab", nil)
	require.NoError(t, err)
	entries := raw.(*mqlCrontab).GetEntries()
	require.NoError(t, entries.Error)
	require.Len(t, entries.Data, 4)

	got := map[int64]any{}
	for _, e := range entries.Data {
		entry := e.(*mqlCrontabEntry)
		f := entry.GetCommandFile()
		require.NoError(t, f.Error)
		if f.IsNull() {
			got[entry.LineNumber.Data] = nil
			continue
		}
		got[entry.LineNumber.Data] = f.Data.Path.Data
	}
	assert.Equal(t, map[int64]any{
		// before PATH is set the cron default applies, where backup is not
		2: "/usr/bin/backup",
		4: "/usr/local/bin/backup",
		5: "/etc/cron.hourly",
		6: nil,
	}, got)
}

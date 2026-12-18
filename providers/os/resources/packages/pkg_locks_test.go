// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"fmt"
	iofs "io/fs"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestIsHeldStatus(t *testing.T) {
	tests := []struct {
		status string
		held   bool
		why    string
	}{
		{"hold ok installed", true, "dpkg records the hold in the want field, which is what apt-mark hold writes"},
		{"install hold installed", true, "opkg records it in the flag field, where dpkg carried it historically"},
		{"install ok installed", false, "the ordinary installed package"},
		{"deinstall ok config-files", false, "removed but configured"},
		{"", false, "no status at all"},
		{"install ok not-installed", false, ""},
		// The reason this reads two fields rather than searching the string:
		// a package may be called anything.
		{"install ok installed hold-foo", false, "a token after the triple is not a hold"},
	}

	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			assert.Equal(t, test.held, isHeldStatus(test.status), test.why)
		})
	}
}

// rpmPkg is an installed package as the rpm listing builds it: the version
// carries a non-zero epoch in front, and Epoch repeats it.
func rpmPkg(name, evr, arch string) Package {
	epoch := ""
	if e, _, ok := strings.Cut(evr, ":"); ok {
		epoch = e
	}
	return Package{Name: name, Version: evr, Epoch: epoch, Arch: arch}
}

// heldNames binds a store to the installed packages and returns the names of
// those it holds.
func heldNames(store versionlockStore, installed ...Package) []string {
	if store == nil {
		return nil
	}
	locks := store.bind(installed)
	var out []string
	for _, p := range installed {
		if locks.holds(p) {
			out = append(out, p.Name)
		}
	}
	return out
}

var vimMinimal = rpmPkg("vim-minimal", "2:8.2.2637-26.el9_8.4", "x86_64")

func formatNevra(p nevraPattern) string {
	none := func(s string) string {
		if s == "" {
			return "None"
		}
		return s
	}
	return fmt.Sprintf("(n=%s e=%s v=%s r=%s a=%s)", p.name, none(p.epoch), none(p.version), none(p.release), none(p.arch))
}

// Measured: RHEL 9.8, dnf 4.14.0, 2026-12-05. Each expectation is what
// hawkey.Subject(entry).get_nevra_possibilities() returned for the forms the
// versionlock plugin asks for, printed in the same layout.
func TestNevraPossibilities(t *testing.T) {
	tests := []struct{ entry, want string }{
		{`g03-globlock*`, `(n=g03 e=None v=globlock* r=None a=None) (n=g03-globlock* e=None v=None r=None a=None)`},
		{`g03-globlock-a`, `(n=g03 e=None v=globlock r=a a=None) (n=g03-globlock e=None v=a r=None a=None) (n=g03-globlock-a e=None v=None r=None a=None)`},
		{`g03-globlock-a-0:1.0-1.*`, `(n=g03-globlock-a e=0 v=1.0 r=1 a=*) (n=g03-globlock-a e=0 v=1.0 r=1.* a=None)`},
		{`g03-globlock*-0:1.0-1.*`, `(n=g03-globlock* e=0 v=1.0 r=1 a=*) (n=g03-globlock* e=0 v=1.0 r=1.* a=None)`},
		{`0:g03-globlock-a-1.0-1.*`, ``},
		{`NetworkManager-cloud-setup`, `(n=NetworkManager e=None v=cloud r=setup a=None) (n=NetworkManager-cloud e=None v=setup r=None a=None) (n=NetworkManager-cloud-setup e=None v=None r=None a=None)`},
		{`g03-globlock-a.x86_64`, `(n=g03 e=None v=globlock r=a a=x86_64) (n=g03 e=None v=globlock r=a.x86_64 a=None) (n=g03-globlock e=None v=a.x86_64 r=None a=None) (n=g03-globlock-a e=None v=None r=None a=x86_64) (n=g03-globlock-a.x86_64 e=None v=None r=None a=None)`},
		{`g03-globlock-a-1.0-1.x86_64`, `(n=g03-globlock-a e=None v=1.0 r=1 a=x86_64) (n=g03-globlock-a e=None v=1.0 r=1.x86_64 a=None) (n=g03-globlock-a-1.0 e=None v=1.x86_64 r=None a=None) (n=g03-globlock-a-1.0-1 e=None v=None r=None a=x86_64) (n=g03-globlock-a-1.0-1.x86_64 e=None v=None r=None a=None)`},
		{`g03-globlock-a-1.0`, `(n=g03-globlock e=None v=a r=1 a=0) (n=g03-globlock e=None v=a r=1.0 a=None) (n=g03-globlock-a e=None v=1.0 r=None a=None) (n=g03-globlock-a-1 e=None v=None r=None a=0) (n=g03-globlock-a-1.0 e=None v=None r=None a=None)`},
		{`vim-minimal-2:8.2.2637-26.el9_8.4.*`, `(n=vim-minimal e=2 v=8.2.2637 r=26.el9_8.4 a=*) (n=vim-minimal e=2 v=8.2.2637 r=26.el9_8.4.* a=None)`},
		{`java-1.8.0-openjdk-1:1.8.0.442.b06-2.el9.x86_64`, `(n=java-1.8.0-openjdk e=1 v=1.8.0.442.b06 r=2.el9 a=x86_64) (n=java-1.8.0-openjdk e=1 v=1.8.0.442.b06 r=2.el9.x86_64 a=None)`},
		{`kernel`, `(n=kernel e=None v=None r=None a=None)`},
		{`a-b`, `(n=a e=None v=b r=None a=None) (n=a-b e=None v=None r=None a=None)`},
		{`foo-1:2`, `(n=foo e=1 v=2 r=None a=None)`},
		{`foo-:1-2`, ``},
		{`foo--1-2`, `(n=foo- e=None v=1 r=2 a=None) (n=foo--1 e=None v=2 r=None a=None) (n=foo--1-2 e=None v=None r=None a=None)`},
		{`foo-1-2-`, `(n=foo-1-2- e=None v=None r=None a=None)`},
		{`x(y)-1-2`, ``},
		{`foo-1.0-1.el9.x86_64.rpm`, `(n=foo e=None v=1.0 r=1.el9.x86_64 a=rpm) (n=foo e=None v=1.0 r=1.el9.x86_64.rpm a=None) (n=foo-1.0 e=None v=1.el9.x86_64.rpm r=None a=None) (n=foo-1.0-1.el9.x86_64 e=None v=None r=None a=rpm) (n=foo-1.0-1.el9.x86_64.rpm e=None v=None r=None a=None)`},
		{`foo bar`, ``},
		{`foo-1-2.`, `(n=foo e=None v=1 r=2. a=None) (n=foo-1 e=None v=2. r=None a=None) (n=foo-1-2. e=None v=None r=None a=None)`},
		{`foo.`, `(n=foo. e=None v=None r=None a=None)`},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			var got []string
			for _, p := range nevraPossibilities(tt.entry) {
				got = append(got, formatNevra(p))
			}
			assert.Equal(t, tt.want, strings.Join(got, " "))
		})
	}
}

// Measured: RHEL 7.9, yum 3.4.3, 2026-12-05. Each expectation is the name
// rpmUtils.miscutils.splitFilename(entry) returned on the host.
func TestYumEntryName(t *testing.T) {
	tests := []struct{ entry, name string }{
		{"g03-globlock*", "g03-globlock"},
		{"g03-globlock-a", "g03"},
		{"g03-globlock-a-0:1.0-1.*", ""},
		{"g03-globlock*-0:1.0-1.*", ""},
		{"0:g03-globlock-a-1.0-1.*", "g03-globlock-a"},
		{"g03-globlock-a-1.0-1.*", "g03-globlock-a"},
		{"g03-globlock-a.x86_64", "g03"},
		{"g03-globlock-a-1.0-1.x86_64", "g03-globlock-a"},
		{"g03-globlock-a-1.0", "g03-globlock"},
		{"g03-weird-x", "g03"},
		{"2:vim-minimal-9.0.2153-1.amzn2.0.9.*", "vim-minimal"},
		{"kernel", "kerne"},
		{"foo-1.0-1.el7.x86_64.rpm", "foo"},
		{".rpm", ""},
		{"NetworkManager-cloud-setup", "NetworkManager"},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			assert.Equal(t, tt.name, yumEntryName(tt.entry))
		})
	}
}

// Measured: RHEL 9.8, dnf 4.14.0 with python3-dnf-plugin-versionlock 4.3.0,
// 2026-12-05. The store held only the entry; held is the packages whose
// pending update `dnf -q check-update` stopped listing, out of the four that
// had one with an empty store. Before this, every entry was cut to a name,
// so `g03-globlock*` and `g03-globlock-a` read g03-globlock-a pinned while
// check-update offered its 2.0-1.
func TestDnfVersionlockHolds(t *testing.T) {
	installed := []Package{
		rpmPkg("NetworkManager", "1:1.54.3-5.el9_8", "x86_64"),
		rpmPkg("NetworkManager-cloud-setup", "1:1.54.3-5.el9_8", "x86_64"),
		rpmPkg("g03-globlock-a", "1.0-1", "x86_64"),
		rpmPkg("g03-vendorchg", "1.0-1", "x86_64"),
		rpmPkg("g03-weird", "1.0-1", "x86_64"),
	}
	tests := []struct {
		entry string
		held  []string
		why   string
	}{
		{"# empty", nil, "a comment"},
		{"g03-globlock*", nil, "the name form allows every version"},
		{"g03-globlock-a", nil, "the name form allows every version"},
		{"g03-globlock-a-0:1.0-1.*", []string{"g03-globlock-a"}, "what dnf versionlock add writes"},
		{"g03-globlock*-0:1.0-1.*", []string{"g03-globlock-a"}, "a glob name with a version"},
		{"0:g03-globlock-a-1.0-1.*", nil, "yum's order: no form parses, dnf skips it"},
		{"g03-vendorchg-0:9.9-1.*", []string{"g03-vendorchg"}, "a version nobody carries: no version is allowed"},
		{"NetworkManager-cloud-setup", []string{"NetworkManager"}, "dnf locks NetworkManager to version cloud, release setup"},
		{"!g03-globlock-a-0:2.0-1.*", nil, "an exclude only keeps 2.0-1 out (check-update stops offering it, a later version would be offered)"},
		{"g03-globlock-a.x86_64", nil, "name.arch allows every version of that arch"},
		{"g03-globlock-a-1.0-1.x86_64", []string{"g03-globlock-a"}, "no epoch"},
		{"g03-globlock-a-1.0", []string{"g03-globlock-a"}, "name-version"},
		{"G03-globlock-a-0:1.0-1.*", nil, "dnf matches names case sensitively"},
		// Measured: check-update still offered g03-vendorchg 2.0-1, the version
		// the entry names. Whether a repository carries the version a lock
		// names is not in the files, so a lock on a version other than the
		// installed one reads as held.
		{"g03-vendorchg-0:2.0-1.*", []string{"g03-vendorchg"}, "locked to a version that is not installed"},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			assert.Equal(t, tt.held, heldNames(parseDnfVersionlockList(tt.entry+"\n"), installed...), tt.why)
		})
	}
}

// Measured: RHEL 7.9, yum 3.4.3 with yum-plugin-versionlock 1.1.31,
// 2026-12-05, the same way as TestDnfVersionlockHolds: held is the packages
// whose update `yum -q check-update` stopped listing.
func TestYumVersionlockHolds(t *testing.T) {
	installed := []Package{
		rpmPkg("g03-globlock-a", "1.0-1", "x86_64"),
		rpmPkg("g03-vendorchg", "1.0-1", "x86_64"),
		rpmPkg("g03-weird", "1.0-1", "x86_64"),
	}
	tests := []struct {
		entry string
		held  []string
		why   string
	}{
		{"g03-globlock*", nil, "locks a package called g03-globlock"},
		{"g03-globlock-a", nil, "locks a package called g03"},
		{"g03-globlock-a-0:1.0-1.*", nil, "dnf's order gives no name"},
		{"g03-globlock*-0:1.0-1.*", nil, "dnf's order gives no name"},
		{"0:g03-globlock-a-1.0-1.*", []string{"g03-globlock-a"}, "what yum versionlock add writes"},
		{"g03-globlock-a-1.0-1.*", []string{"g03-globlock-a"}, "no epoch"},
		{"0:g03-vendorchg-9.9-1.*", []string{"g03-vendorchg"}, "a version nobody carries"},
		{"!0:g03-globlock-a-2.0-1.*", nil, "an exclude only keeps 2.0-1 out"},
		{"g03-globlock-a.x86_64", nil, "locks a package called g03"},
		{"g03-globlock-a-1.0-1.x86_64", []string{"g03-globlock-a"}, "an arch instead of a glob"},
		{"g03-globlock-a-1.0", nil, "locks a package called g03-globlock"},
		{"0:G03-globlock-a-1.0-1.*", []string{"g03-globlock-a"}, "yum lower-cases both names"},
		{"g03-weird-x", nil, "locks a package called g03"},
		{"0:g03-globlock-a-1.*-*.*", []string{"g03-globlock-a"}, "yum compares the version as a string, so a glob allows nothing"},
		// Measured: check-update still offered g03-vendorchg 2.0-1, see the
		// same case in TestDnfVersionlockHolds.
		{"0:g03-vendorchg-2.0-1.*", []string{"g03-vendorchg"}, "locked to a version that is not installed"},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			assert.Equal(t, tt.held, heldNames(parseYumVersionlockList(tt.entry+"\n"), installed...), tt.why)
		})
	}
}

// Synthetic: hawkey's name.arch form; no measured host had a package
// installed for two arches with a lock on one.
func TestDnfVersionlockNameArchHoldsTheOtherArch(t *testing.T) {
	installed := []Package{rpmPkg("g03-multi", "2.0-1", "x86_64"), rpmPkg("g03-multi", "2.0-1", "i686")}
	locks := parseDnfVersionlockList("g03-multi.x86_64\n").bind(installed)
	assert.False(t, locks.holds(installed[0]), "every x86_64 version is allowed")
	assert.True(t, locks.holds(installed[1]), "no i686 version is allowed")
}

// Synthetic: a `#` after an entry is part of it in both plugins. dnf then
// parses no form (a space is not allowed in one) and skips the entry; yum's
// splitFilename puts it in the arch and still reads the name.
func TestVersionlockListInlineHashIsNotAComment(t *testing.T) {
	assert.Empty(t, heldNames(parseDnfVersionlockList("g03-lock-0:1.0-1.* # held for testing\n"), g03Lock))
	assert.Equal(t, []string{"g03-lock"}, heldNames(parseYumVersionlockList("0:g03-lock-1.0-1.* # held for testing\n"), g03Lock))
}

func TestParseVersionlockListFixtures(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		parse   func(string) versionlockStore
		why     string
	}{
		{"versionlock_dnf4.list", parseDnfVersionlockList, "written by dnf versionlock add on almalinux:9"},
		{"versionlock_yum.list", parseYumVersionlockList, "written by yum versionlock add on amazonlinux:2"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/" + tc.fixture)
			require.NoError(t, err)

			store := tc.parse(string(raw))
			installed := []Package{vimMinimal, rpmPkg("vim", "2:8.2.2637-26.el9_8.4", "x86_64"), rpmPkg("bash", "5.1.8-9.el9", "x86_64")}
			// A different package on the same host is not locked, including
			// one whose name is a prefix of the locked one.
			assert.Equal(t, []string{"vim-minimal"}, heldNames(store, installed...), tc.why)
		})
	}
}

func TestParseVersionlockTOMLFixture(t *testing.T) {
	// dnf5 changed the format, not just the path.
	raw, err := os.ReadFile("testdata/versionlock_dnf5.toml")
	require.NoError(t, err)

	locks := parseVersionlockTOML(raw)
	assert.True(t, locks.has("vim-minimal"), "written by dnf versionlock add on fedora:latest")
	assert.Len(t, locks, 1)
	assert.False(t, locks.has("vim"))
}

func TestParseZypperLocksFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/zypp_locks")
	require.NoError(t, err)

	locks := parseZypperLocks(string(raw))
	assert.True(t, locks.holds(Package{Name: "vim"}), "written by zypper al on opensuse/leap:15")
	assert.False(t, locks.holds(Package{Name: "gvim"}), "zypper al writes a glob, not a substring")
	assert.Len(t, locks, 1)
}

// A lock on something that is not a package does not hold an installed package
// at its version, so it must not mark one pinned.
func TestParseZypperLocksSkipsNonPackageLocks(t *testing.T) {
	locks := parseZypperLocks(`type: package
match_type: glob
case_sensitive: on
solvable_name: vim

type: pattern
match_type: glob
case_sensitive: on
solvable_name: devel_basis
`)
	assert.True(t, locks.holds(Package{Name: "vim"}))
	assert.False(t, locks.holds(Package{Name: "devel_basis"}), "a pattern lock is not a package lock")
	assert.Len(t, locks, 1)
}

// An absent store is the normal state of most hosts: the plugin is not
// installed, so nothing is locked. It must not read as an error.
func TestReadLocksWithNoStore(t *testing.T) {
	fs := afero.NewMemMapFs()
	locks, err := readVersionlock(fs)
	require.NoError(t, err)
	assert.Empty(t, locks)
	zlocks, err := readZypperLocks(fs)
	require.NoError(t, err)
	assert.Empty(t, zlocks)
}

func TestReadVersionlockPrefersTheNewestStore(t *testing.T) {
	// RHEL 9 symlinks the yum path onto the dnf one; a host that carries both
	// a dnf5 and a dnf4 store should be read as dnf5.
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/etc/dnf/versionlock.toml",
		[]byte("version = \"1.0\"\n\n[[packages]]\nname = \"from-toml\"\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/dnf/plugins/versionlock.list",
		[]byte("from-list-1.0-1.el9.*\n"), 0o644))

	locks, err := readVersionlock(fs)
	require.NoError(t, err)
	assert.Equal(t, []string{"from-toml"}, heldNames(locks,
		rpmPkg("from-toml", "1.0-1.el9", "x86_64"), rpmPkg("from-list", "1.0-1.el9", "x86_64")))
}

func TestLockedNamesGlob(t *testing.T) {
	locks := lockedNames{"kernel*": struct{}{}, "nginx": struct{}{}}
	assert.True(t, locks.has("kernel-core"), "a glob lock covers the packages it matches")
	assert.True(t, locks.has("nginx"))
	assert.False(t, locks.has("bash"))
	assert.False(t, lockedNames{}.has("anything"), "an empty store locks nothing")
	assert.False(t, locks.has(""), "an empty name matches nothing")
}

// The opkg status fixture in this repo has carried a held package since before
// this field existed: `Status: install hold installed` on libc. It is the one
// fixture that already contained the shape, so it is the one that proves the
// status-file path end to end rather than proving the helper in isolation.
func TestOpkgFixtureReportsTheHeldPackage(t *testing.T) {
	raw, err := os.ReadFile("testdata/packages_opkg_statusfile.toml")
	require.NoError(t, err)

	// pull the embedded status file out of the mock fixture
	content := string(raw)
	start := strings.Index(content, `[files."/usr/lib/opkg/status"]`)
	require.GreaterOrEqual(t, start, 0)
	start = strings.Index(content[start:], `"""`) + start + 3
	end := strings.Index(content[start:], `"""`) + start

	pkgs, err := ParseOpkgPackages(strings.NewReader(content[start:end]))
	require.NoError(t, err)
	require.NotEmpty(t, pkgs)

	pinned := map[string]bool{}
	for _, p := range pkgs {
		pinned[p.Name] = p.Pinned
	}
	// Both of the fixture's held packages, and only those two.
	assert.True(t, pinned["libc"], "libc carries `Status: install hold installed`")
	assert.True(t, pinned["libpthread"], "libpthread carries it too")

	var held []string
	for name, isPinned := range pinned {
		if isPinned {
			held = append(held, name)
		}
	}
	assert.ElementsMatch(t, []string{"libc", "libpthread"}, held,
		"exactly the held packages are pinned, out of %d in the fixture", len(pinned))
}

// /etc/dnf/versionlock.toml on Fedora 44: a lock from `dnf versionlock add`
// and an entry as `dnf versionlock exclude` writes it. The exclude only keeps
// one version out (`dnf versionlock list` prints `evr != 3:2.0-1` and
// check-update still offers the update), so it does not hold the package.
const fedora44VersionlockTOML = `version = "1.0"

[[packages]]
name = "g03-lock"
comment = "Added by 'versionlock add' command on 2026-10-03 00:35:13"

[[packages.conditions]]
key = "evr"
comparator = "="
value = "1.0-1"

[[packages]]
name = "g03-epoch"
comment = "Added by 'versionlock exclude' command on 2026-10-03 01:56:44"

[[packages.conditions]]
key = "evr"
comparator = "!="
value = "3:2.0-1"
`

func TestParseVersionlockTOMLExcludeIsNotAPin(t *testing.T) {
	locks := parseVersionlockTOML([]byte(fedora44VersionlockTOML))
	assert.True(t, locks.has("g03-lock"))
	assert.False(t, locks.has("g03-epoch"), "an exclude entry keeps one version out, it holds nothing")
}

// The dnf4 (AlmaLinux 9) and yum (RHEL 7) stores write an exclude as a line
// starting with `!`.
func TestParseVersionlockListExcludeIsNotAPin(t *testing.T) {
	dnf4 := "\n# Added lock on Sat Oct  3 00:35:17 2026\ng03-lock-0:1.0-1.*\n\n# Added exclude on g03\n!g03-vlexcl-0:1.5-1.*\n"
	yum3 := "\n# Added locks on Sat Oct  3 00:35:13 2026\n0:g03-lock-1.0-1.*\n\n# Added exclude on g03\n!0:g03-vlexcl-1.5-1.*\n"
	installed := []Package{g03Lock, rpmPkg("g03-vlexcl", "1.0-1", "x86_64")}
	assert.Equal(t, []string{"g03-lock"}, heldNames(parseDnfVersionlockList(dnf4), installed...))
	assert.Equal(t, []string{"g03-lock"}, heldNames(parseYumVersionlockList(yum3), installed...))
}

// permissionFs refuses to open one path, as the local filesystem does for a
// non-root user and a 0600 file.
type permissionFs struct {
	afero.Fs
	denied string
}

func (p permissionFs) Open(name string) (afero.File, error) {
	if name == p.denied {
		return nil, &iofs.PathError{Op: "open", Path: name, Err: iofs.ErrPermission}
	}
	return p.Fs.Open(name)
}

// `chmod 600 /etc/dnf/plugins/versionlock.list` and a non-root scan: the
// store exists and holds g03-lock, so "nothing is locked" is a guess.
func TestReadVersionlockUnreadableStoreIsAnError(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/etc/dnf/plugins/versionlock.list", []byte("g03-lock-0:1.0-1.*\n"), 0o600))
	locks, err := readVersionlock(permissionFs{Fs: mem, denied: "/etc/dnf/plugins/versionlock.list"})
	require.Error(t, err)
	assert.ErrorIs(t, err, iofs.ErrPermission)
	assert.Nil(t, locks)
}

// g03LockEntry is the lock on g03-lock 1.0-1 as each plugin's `versionlock
// add` writes it: dnf puts the epoch after the name, yum in front.
func g03LockEntry(dir string) string {
	if strings.HasPrefix(dir, "/etc/yum") {
		return "0:g03-lock-1.0-1.*\n"
	}
	return "g03-lock-0:1.0-1.*\n"
}

// enabled = 0 in the plugin's configuration turns the locks off: dnf
// check-update offers g03-lock 2.0-1 again.
func TestReadVersionlockDisabledPlugin(t *testing.T) {
	for _, dir := range []string{"/etc/dnf/plugins", "/etc/yum/pluginconf.d"} {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, dir+"/versionlock.conf",
			[]byte("[main]\nenabled = 0\nlocklist = "+dir+"/versionlock.list\n"), 0o644))
		require.NoError(t, afero.WriteFile(fs, dir+"/versionlock.list", []byte(g03LockEntry(dir)), 0o644))
		locks, err := readVersionlock(fs)
		require.NoError(t, err, dir)
		assert.Empty(t, heldNames(locks, g03Lock), dir)
	}
}

// `plugins=0` in dnf.conf or yum.conf turns the versionlock plugin off with
// every other plugin: dnf and yum offer the locked package's update again.
// yum loads no plugins when yum.conf does not ask for them; dnf loads them
// unless it is told not to.
func TestReadVersionlockPluginsOff(t *testing.T) {
	tests := []struct {
		name, dir, mainPath, main string
		locked                    bool
	}{
		{"dnf plugins=0", "/etc/dnf/plugins", "/etc/dnf/dnf.conf", "[main]\ngpgcheck=1\nplugins=0\n", false},
		{"dnf plugins=1", "/etc/dnf/plugins", "/etc/dnf/dnf.conf", "[main]\nplugins=1\n", true},
		{"dnf plugins not set", "/etc/dnf/plugins", "/etc/dnf/dnf.conf", "[main]\ngpgcheck=1\n", true},
		{"yum plugins=0", "/etc/yum/pluginconf.d", "/etc/yum.conf", "[main]\nplugins=0\n", false},
		{"yum plugins=1", "/etc/yum/pluginconf.d", "/etc/yum.conf", "[main]\nplugins=1\n", true},
		{"yum plugins not set", "/etc/yum/pluginconf.d", "/etc/yum.conf", "[main]\ngpgcheck=1\n", false},
		{"plugins outside [main]", "/etc/dnf/plugins", "/etc/dnf/dnf.conf", "[main]\n[fedora]\nplugins=0\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			require.NoError(t, afero.WriteFile(fs, tt.dir+"/versionlock.conf", []byte("[main]\nenabled = 1\n"), 0o644))
			require.NoError(t, afero.WriteFile(fs, tt.dir+"/versionlock.list", []byte(g03LockEntry(tt.dir)), 0o644))
			require.NoError(t, afero.WriteFile(fs, tt.mainPath, []byte(tt.main), 0o644))
			locks, err := readVersionlock(fs)
			require.NoError(t, err)
			assert.Equal(t, tt.locked, len(heldNames(locks, g03Lock)) == 1)
		})
	}
}

// The plugin reads its locks from the file its configuration names.
func TestReadVersionlockFollowsLocklist(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/etc/yum/pluginconf.d/versionlock.conf",
		[]byte("[main]\nenabled = 1\nlocklist = /etc/yum/locks.list\n# show_hint = 1\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/yum/locks.list", []byte("0:g03-lock-1.0-1.*\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/yum/pluginconf.d/versionlock.list", []byte("0:stale-1.0-1.*\n"), 0o644))
	locks, err := readVersionlock(fs)
	require.NoError(t, err)
	assert.Equal(t, []string{"g03-lock"}, heldNames(locks, g03Lock, rpmPkg("stale", "1.0-1", "x86_64")))
}

// dnf reads only the store its own plugin configuration names. With the dnf4
// plugin installed and no lock added yet, a yum store left on the host holds
// nothing.
func TestReadVersionlockEnabledPluginWithoutStore(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/etc/dnf/plugins/versionlock.conf",
		[]byte("[main]\nenabled = 1\nlocklist = /etc/dnf/plugins/versionlock.list\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/yum/pluginconf.d/versionlock.list", []byte("0:stale-1.0-1.*\n"), 0o644))
	locks, err := readVersionlock(fs)
	require.NoError(t, err)
	assert.Empty(t, heldNames(locks, rpmPkg("stale", "1.0-1", "x86_64")))
}

// The configuration as AlmaLinux 9 and RHEL 7 ship it, plus the spellings
// dnf and yum accept for a boolean.
func TestParseVersionlockConf(t *testing.T) {
	enabled, list := parseVersionlockConf("[main]\nenabled = 1\nlocklist = /etc/dnf/plugins/versionlock.list\n")
	assert.True(t, enabled)
	assert.Equal(t, "/etc/dnf/plugins/versionlock.list", list)

	for _, off := range []string{"0", "False", "no", "off"} {
		enabled, _ = parseVersionlockConf("[main]\nenabled=" + off + "\n")
		assert.False(t, enabled, off)
	}
	// only [main] counts
	enabled, _ = parseVersionlockConf("[main]\nenabled = 1\n[other]\nenabled = 0\n")
	assert.True(t, enabled)
	// a commented-out setting is not a setting
	enabled, _ = parseVersionlockConf("[main]\n# enabled = 0\n")
	assert.True(t, enabled)
}

// With StructuredErrors an unreadable store makes pinned an error on every
// package; without it, v13's false is kept.
func TestMarkPinnedUnreadableStore(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	denied := &iofs.PathError{Op: "open", Path: "/etc/dnf/versionlock.toml", Err: iofs.ErrPermission}

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	pkgs := markPinned([]Package{{Name: "g03-lock"}}, nil, denied)
	assert.False(t, pkgs[0].Pinned)
	assert.NoError(t, pkgs[0].PinnedErr)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	pkgs = markPinned([]Package{{Name: "g03-lock"}}, nil, denied)
	require.Error(t, pkgs[0].PinnedErr)
	assert.ErrorIs(t, pkgs[0].PinnedErr, llx.ErrForbidden)
}

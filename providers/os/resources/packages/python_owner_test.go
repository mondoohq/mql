// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("./testdata/" + name)
	require.NoError(t, err)
	return string(b)
}

// Measured: rpmPythonOwnersCmd (rpm piped through grep, with the exit status
// line) in an amazonlinux:2023 container with python3-jwt
// and python3-requests installed, 2026-12-02. python3-jwt and
// python3-jwt+crypto both list the PyJWT dist-info.
func TestParseRpmPythonOwners_AmazonLinux2023(t *testing.T) {
	idx, ok := ParseRpmPythonOwners(readFixture(t, "rpm-python-owners-amazonlinux2023.txt"))
	require.True(t, ok, "the fixture ends with the exit status line")
	assert.Equal(t, OwnershipComplete, idx.Completeness())

	const meta = "/usr/lib/python3.9/site-packages/PyJWT-2.4.0.dist-info/METADATA"
	assert.ElementsMatch(t, []string{"python3-jwt", "python3-jwt+crypto"}, idx.owners[meta], "a file shared by two packages keeps both owners")

	owner, state := idx.Lookup(meta)
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-jwt", owner, "the owner without a +extra suffix wins")

	// the directory itself is listed too
	_, state = idx.Lookup("/usr/lib/python3.9/site-packages/PyJWT-2.4.0.dist-info")
	assert.Equal(t, OwnerFound, state)

	// a complete index says "not owned" for a path it does not hold
	owner, state = idx.Lookup("/usr/local/lib/python3.9/site-packages/pip-24.0.dist-info/METADATA")
	assert.Equal(t, OwnerNone, state)
	assert.Empty(t, owner)
}

// Synthetic: lines a real rpm run does not print, plus the empty answer.
func TestParseRpmPythonOwners_Edge(t *testing.T) {
	idx, ok := ParseRpmPythonOwners("python3-six\t/usr/lib/python3.9/site-packages/six-1.16.0-py3.9.egg-info\n" +
		"warning: something\n" +
		"notabsolute\tusr/lib/x.dist-info\n" +
		"bad name\t/usr/lib/y.dist-info\n" +
		"python3-x\t/usr/lib/python3.9/site-packages/x/__init__.py\n\n" +
		"__mql_rpm_rc=0\n")
	assert.True(t, ok)
	assert.Equal(t, 1, idx.Len(), "single-file egg-info is kept, everything else dropped")

	// no Python metadata owned: only the status line is left
	empty, ok := ParseRpmPythonOwners("__mql_rpm_rc=0\n")
	assert.True(t, ok)
	assert.Equal(t, OwnershipComplete, empty.Completeness(), "no owned Python metadata is a complete answer")
	_, state := empty.Lookup("/usr/lib/python3/site-packages/a.dist-info/METADATA")
	assert.Equal(t, OwnerNone, state)
}

// Synthetic: a killed or failing rpm leaves truncated output. Without the
// success line the output must not be used.
func TestParseRpmPythonOwners_RequiresExitStatus(t *testing.T) {
	body := "python3-six\t/usr/lib/python3.9/site-packages/six-1.16.0-py3.9.egg-info\n"
	_, ok := ParseRpmPythonOwners(body)
	assert.False(t, ok, "status line missing")
	_, ok = ParseRpmPythonOwners(body + "__mql_rpm_rc=137\n")
	assert.False(t, ok, "rpm was killed")
	_, ok = ParseRpmPythonOwners(body + "__mql_rpm_rc=1\n")
	assert.False(t, ok, "rpm failed")
	_, ok = ParseRpmPythonOwners("")
	assert.False(t, ok, "empty output")
}

// Measured: dpkg -S '*.dist-info/METADATA' '*.egg-info/PKG-INFO' '*.egg-info'
// in debian:12 with python3-requests and ufw installed, 2026-12-02. The
// output holds PKG-INFO files and single-entry egg-info directories.
func TestParseDpkgPythonOwners_Debian12(t *testing.T) {
	idx := ParseDpkgPythonOwners(readFixture(t, "dpkg-python-owners-debian12.txt"))
	assert.Equal(t, OwnershipComplete, idx.Completeness())

	owner, state := idx.Lookup("/usr/lib/python3/dist-packages/requests-2.28.1.egg-info/PKG-INFO")
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-requests", owner)

	owner, state = idx.Lookup("/usr/lib/python3/dist-packages/chardet-5.1.0.dist-info/METADATA")
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-chardet", owner)

	owner, state = idx.Lookup("/usr/lib/python3/dist-packages/ufw-0.36.2.egg-info")
	assert.Equal(t, OwnerFound, state, "single-entry egg-info")
	assert.Equal(t, "ufw", owner)
}

// Measured: dpkgPythonListsCmd in debian:12 with python3-requests and ufw
// installed, 2026-12-06, the same image whose dpkg -S output is
// dpkg-python-owners-debian12.txt (dpkg -S printed that fixture byte for byte
// again). Every path dpkg -S names must get the same owner from the lists.
func TestParseDpkgPythonListMatches_Debian12(t *testing.T) {
	fromLists := ParseDpkgPythonListMatches(readFixture(t, "dpkg-python-lists-debian12.txt"))
	assert.Equal(t, OwnershipComplete, fromLists.Completeness())

	dpkgOut := readFixture(t, "dpkg-python-owners-debian12.txt")
	fromDpkg := ParseDpkgPythonOwners(dpkgOut)
	paths := 0
	for line := range strings.SplitSeq(dpkgOut, "\n") {
		_, path, ok := strings.Cut(line, ": /")
		if !ok {
			continue
		}
		path = "/" + path
		paths++
		wantOwner, wantState := fromDpkg.Lookup(path)
		gotOwner, gotState := fromLists.Lookup(path)
		assert.Equal(t, wantState, gotState, path)
		assert.Equal(t, wantOwner, gotOwner, path)
	}
	assert.Equal(t, 13, paths)

	_, state := fromLists.Lookup("/usr/lib/python3/dist-packages/unlisted-1.dist-info/METADATA")
	assert.Equal(t, OwnerNone, state)
}

// Synthetic: a multi-arch list name, a list with no package name, a list
// outside the dpkg info directory, and output that is not grep's.
func TestParseDpkgPythonListMatches_Edge(t *testing.T) {
	idx := ParseDpkgPythonListMatches("" +
		"/var/lib/dpkg/info/python3-ma:amd64.list:/usr/lib/python3/dist-packages/ma-1.dist-info/METADATA\r\n" +
		"grep: /var/lib/dpkg/info/broken.list: Permission denied\n" +
		"/var/lib/dpkg/info/.list:/usr/lib/python3/dist-packages/empty-1.dist-info/METADATA\n" +
		"/elsewhere/x.list:/usr/lib/python3/dist-packages/x-1.dist-info/METADATA\n")

	owner, state := idx.Lookup("/usr/lib/python3/dist-packages/ma-1.dist-info/METADATA")
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-ma", owner)
	_, state = idx.Lookup("/usr/lib/python3/dist-packages/empty-1.dist-info/METADATA")
	assert.Equal(t, OwnerNone, state)
	_, state = idx.Lookup("/usr/lib/python3/dist-packages/x-1.dist-info/METADATA")
	assert.Equal(t, OwnerNone, state)
}

// Measured: the same command in ubuntu:24.04, 2026-12-02.
func TestParseDpkgPythonOwners_Ubuntu2404(t *testing.T) {
	idx := ParseDpkgPythonOwners(readFixture(t, "dpkg-python-owners-ubuntu2404.txt"))
	owner, state := idx.Lookup("/usr/lib/python3/dist-packages/idna-3.6.dist-info/METADATA")
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-idna", owner)
}

// Synthetic: dpkg forms no image showed here (several owners, an owner with a
// Multi-Arch qualifier, diversion lines).
func TestParseDpkgPythonOwners_Edge(t *testing.T) {
	idx := ParseDpkgPythonOwners("" +
		"python3-foo:amd64, python3-bar: /usr/lib/python3/dist-packages/foo-1.dist-info/METADATA\n" +
		"diversion by dash from: /usr/lib/python3/dist-packages/x.egg-info\n" +
		"dpkg-query: no path found matching pattern *.egg-info\n" +
		"libfoo: /usr/lib/libfoo.so\n")
	assert.Equal(t, 1, idx.Len())
	assert.ElementsMatch(t, []string{"python3-foo", "python3-bar"}, idx.owners["/usr/lib/python3/dist-packages/foo-1.dist-info/METADATA"])
	owner, _ := idx.Lookup("/usr/lib/python3/dist-packages/foo-1.dist-info/METADATA")
	assert.Equal(t, "python3-bar", owner, "lexical order without a +extra owner")
}

func TestPrimaryOwner(t *testing.T) {
	assert.Equal(t, "python3-jwt", PrimaryOwner([]string{"python3-jwt+crypto", "python3-jwt"}))
	assert.Equal(t, "a", PrimaryOwner([]string{"b", "a"}))
	assert.Equal(t, "a+x", PrimaryOwner([]string{"b+x", "a+x"}))
	assert.Equal(t, "", PrimaryOwner(nil))
}

// Synthetic: the three completeness levels against a path the index lacks.
func TestPythonOwnershipCompleteness(t *testing.T) {
	const owned, other = "/usr/lib/python3/dist-packages/a.dist-info/METADATA", "/usr/lib/python3/dist-packages/b.dist-info/METADATA"
	for _, tc := range []struct {
		c         Completeness
		wantOwned OwnerState
		wantOther OwnerState
	}{
		{OwnershipComplete, OwnerFound, OwnerNone},
		{OwnershipPartial, OwnerFound, OwnerUndetermined},
		{OwnershipUnavailable, OwnerUndetermined, OwnerUndetermined},
	} {
		idx := NewPythonOwnership(tc.c)
		idx.Add(owned, "python3-a")
		_, s := idx.Lookup(owned)
		assert.Equal(t, tc.wantOwned, s, "completeness %d, owned path", tc.c)
		_, s = idx.Lookup(other)
		assert.Equal(t, tc.wantOther, s, "completeness %d, missing path", tc.c)
	}
	var nilIdx *PythonOwnership
	_, s := nilIdx.Lookup(owned)
	assert.Equal(t, OwnerUndetermined, s)

}

// Synthetic: how managers combine. The weakest part decides what a missing
// path means.
func TestMergePythonOwnerships(t *testing.T) {
	const p = "/usr/lib/python3/dist-packages/a-1.dist-info/METADATA"
	complete := NewPythonOwnership(OwnershipComplete)
	complete.Add(p, "python3-a")
	partial := NewPythonOwnership(OwnershipPartial)

	assert.Equal(t, OwnershipUnavailable, MergePythonOwnerships().Completeness(), "no resolver")
	assert.Equal(t, OwnershipUnavailable, MergePythonOwnerships(nil).Completeness(), "a failed resolver")
	assert.Equal(t, OwnershipUnavailable, MergePythonOwnerships(complete, nil).Completeness(), "one failed among several")
	assert.Equal(t, OwnershipPartial, MergePythonOwnerships(complete, partial).Completeness(), "partial with complete")
	assert.Equal(t, OwnershipComplete, MergePythonOwnerships(complete).Completeness())

	m := MergePythonOwnerships(complete, partial)
	owner, state := m.Lookup(p)
	assert.Equal(t, OwnerFound, state, "an owner found stays found")
	assert.Equal(t, "python3-a", owner)
	_, state = m.Lookup("/usr/lib/python3/dist-packages/b-1.dist-info/METADATA")
	assert.Equal(t, OwnerUndetermined, state, "a missing path in a partial merge is not 'not owned'")

	// Downgrade only lowers
	complete.Downgrade(OwnershipPartial)
	assert.Equal(t, OwnershipPartial, complete.Completeness())
	complete.Downgrade(OwnershipComplete)
	assert.Equal(t, OwnershipPartial, complete.Completeness())
}

// linkFS is a filesystem that can read links, and counts how often it is asked.
type linkFS struct {
	afero.Fs
	links map[string]string
	calls int
}

func (f *linkFS) ReadlinkIfPossible(name string) (string, error) {
	f.calls++
	if t, ok := f.links[name]; ok {
		return t, nil
	}
	return "", os.ErrInvalid
}

// Synthetic: dpkg records /usr/lib, the Python resource sees /lib on a
// merged-usr system.
func TestLookupPaths_NoLinkReader(t *testing.T) {
	idx := NewPythonOwnership(OwnershipComplete)
	idx.Add("/usr/lib/python3/dist-packages/a-1.dist-info/METADATA", "python3-a")
	got := idx.LookupPaths(afero.NewMemMapFs(), "/lib/python3/dist-packages/a-1.dist-info/METADATA")
	assert.Equal(t, "/lib/python3/dist-packages/a-1.dist-info/METADATA", got[0])
	assert.Contains(t, got, "/usr/lib/python3/dist-packages/a-1.dist-info/METADATA", "/lib is tried under /usr")
	assert.Contains(t, got, "/usr/lib/python3/dist-packages/a-1.dist-info", "the metadata directory follows its file")
	owner, state := idx.Lookup(got...)
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-a", owner)

	// a single-file egg-info has no directory form
	got = idx.LookupPaths(nil, "/usr/lib/python3/dist-packages/b-1.egg-info")
	assert.Equal(t, "/usr/lib/python3/dist-packages/b-1.egg-info", got[0])
	assert.NotContains(t, got, "/usr/lib/python3/dist-packages")
}

// Synthetic: symlinks at the top level (/lib) and below it (a linked
// dist-packages directory), each resolved once however many packages ask.
func TestLookupPaths_ResolvesLinksOncePerDirectory(t *testing.T) {
	fs := &linkFS{Fs: afero.NewMemMapFs(), links: map[string]string{
		"/lib":                         "usr/lib",
		"/usr/lib/python3/site-linked": "/usr/lib/python3/dist-packages",
	}}
	idx := NewPythonOwnership(OwnershipComplete)
	idx.Add("/usr/lib/python3/dist-packages/a-1.dist-info/METADATA", "python3-a")
	idx.Add("/usr/lib/python3/dist-packages/b-1.dist-info/METADATA", "python3-b")

	for path, want := range map[string]string{
		"/lib/python3/site-linked/a-1.dist-info/METADATA": "python3-a",
		"/lib/python3/site-linked/b-1.dist-info/METADATA": "python3-b",
	} {
		owner, state := idx.Lookup(idx.LookupPaths(fs, path)...)
		assert.Equal(t, OwnerFound, state, path)
		assert.Equal(t, want, owner, path)
	}
	callsAfterTwo := fs.calls
	for range 50 {
		idx.LookupPaths(fs, "/lib/python3/site-linked/a-1.dist-info/METADATA")
	}
	assert.Equal(t, callsAfterTwo, fs.calls, "resolved prefixes are not read again")
}

// readlinkRunner answers readlink as the scanned system does: the target and
// exit 0 for a link, exit 1 for anything else.
type readlinkRunner struct {
	links    map[string]string
	noTool   bool
	commands []string
}

func (r *readlinkRunner) RunCommand(command string) (*shared.Command, error) {
	r.commands = append(r.commands, command)
	if r.noTool {
		// as sudo reports it
		return &shared.Command{Command: command, ExitStatus: 1, Stdout: &bytes.Buffer{}, Stderr: bytes.NewBufferString("sudo: readlink: command not found\n")}, nil
	}
	name, ok := strings.CutPrefix(command, "readlink ")
	if t, linked := r.links[name]; ok && linked {
		return &shared.Command{Command: command, Stdout: bytes.NewBufferString(t + "\n"), Stderr: &bytes.Buffer{}}, nil
	}
	return &shared.Command{Command: command, ExitStatus: 1, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}, nil
}

// Measured: SLES 12 SP5, 2026-12-05. /usr/lib64/python is a link to
// python2.7 (readlink prints "python2.7", exit 0; /usr/lib64 and the
// site-packages directory exit 1). rpm -ql python-cffi lists the egg-info
// under python2.7, and the python walk reports it under the link as well.
// Over SSH the filesystem cannot read links, so the lookup has to run
// readlink on the host.
func TestPythonLookupFs_SSHResolvesLinkedSitePackages(t *testing.T) {
	idx, ok := ParseRpmPythonOwners("python-cffi\t/usr/lib64/python2.7/site-packages/cffi-1.11.5-py2.7.egg-info\n" +
		"python-cffi\t/usr/lib64/python2.7/site-packages/cffi-1.11.5-py2.7.egg-info/PKG-INFO\n__mql_rpm_rc=0\n")
	require.True(t, ok)
	runner := &readlinkRunner{links: map[string]string{"/usr/lib64/python": "python2.7"}}
	fs := PythonLookupFs(afero.NewMemMapFs(), runner)
	_, isLinkReader := fs.(afero.LinkReader)
	require.True(t, isLinkReader)

	for _, path := range []string{
		"/usr/lib64/python/site-packages/cffi-1.11.5-py2.7.egg-info/PKG-INFO",
		"/usr/lib64/python/site-packages/cffi-1.11.5-py2.7.egg-info",
	} {
		owner, state := idx.Lookup(idx.LookupPaths(fs, path)...)
		assert.Equal(t, OwnerFound, state, path)
		assert.Equal(t, "python-cffi", owner, path)
	}
	assert.Equal(t, "readlink /", runner.commands[0])
	assert.Contains(t, runner.commands, "readlink /usr/lib64/python")
	asked := len(runner.commands)
	for range 50 {
		idx.LookupPaths(fs, "/usr/lib64/python/site-packages/cffi-1.11.5-py2.7.egg-info/PKG-INFO")
	}
	assert.Equal(t, asked, len(runner.commands), "each directory prefix is read once")

	// the python2.7 path itself is owned without any link
	owner, state := idx.Lookup(idx.LookupPaths(fs, "/usr/lib64/python2.7/site-packages/cffi-1.11.5-py2.7.egg-info/PKG-INFO")...)
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python-cffi", owner)
}

// Synthetic: a filesystem that reads links is used as it is, and a host
// without readlink keeps the filesystem, so /lib is still tried under /usr.
func TestPythonLookupFs_KeepsFilesystem(t *testing.T) {
	lfs := &linkFS{Fs: afero.NewMemMapFs()}
	runner := &readlinkRunner{}
	assert.Same(t, lfs, PythonLookupFs(lfs, runner))
	assert.Empty(t, runner.commands, "a filesystem that reads links needs no command")

	mem := afero.NewMemMapFs()
	fs := PythonLookupFs(mem, &readlinkRunner{noTool: true})
	_, isLinkReader := fs.(afero.LinkReader)
	assert.False(t, isLinkReader)
	assert.Contains(t, NewPythonOwnership(OwnershipComplete).LookupPaths(fs, "/lib64/python3/site-packages/a-1.dist-info"), "/usr/lib64/python3/site-packages/a-1.dist-info")
}

// Synthetic: a dist-info directory whose METADATA is missing is the path the
// python resource reads from the directory name. dpkg lists the METADATA file
// of a dist-info but not the directory, so the directory form must look at its
// children, and when none is listed the answer is unknown, not "not owned".
func TestLookup_DistInfoDirectory(t *testing.T) {
	const dir = "/usr/lib/python3/dist-packages/a-1.dist-info"
	idx := ParseDpkgPythonOwners("python3-a: " + dir + "/METADATA\n")
	owner, state := idx.Lookup(idx.LookupPaths(nil, dir)...)
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-a", owner)

	_, state = idx.Lookup(idx.LookupPaths(nil, "/usr/lib/python3/dist-packages/b-1.dist-info")...)
	assert.Equal(t, OwnerUndetermined, state, "dpkg does not list directories: null, never false")

	// the file form of a package nothing owns is a real "not owned"
	_, state = idx.Lookup(idx.LookupPaths(nil, "/usr/local/lib/python3/dist-packages/c-1.dist-info/METADATA")...)
	assert.Equal(t, OwnerNone, state)

	// rpm lists directories, so there the directory form is conclusive
	rpm, ok := ParseRpmPythonOwners("python3-a\t" + dir + "\n__mql_rpm_rc=0\n")
	require.True(t, ok)
	_, state = rpm.Lookup(rpm.LookupPaths(nil, dir)...)
	assert.Equal(t, OwnerFound, state)
	_, state = rpm.Lookup(rpm.LookupPaths(nil, "/usr/lib/python3/dist-packages/b-1.dist-info")...)
	assert.Equal(t, OwnerNone, state)
}

func TestIsPythonMetadataPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/usr/lib/python3/dist-packages/a-1.dist-info/METADATA":    true,
		"/usr/lib/python3/dist-packages/a-1.egg-info/PKG-INFO":     true,
		"/usr/lib/python3/dist-packages/a-1.egg-info":              true,
		"/usr/lib/python3/dist-packages/a-1.dist-info":             true,
		"/app/requirements.txt":                                    false,
		"/usr/lib/python3/dist-packages/a/__init__.py":             false,
		"/usr/lib/python3/dist-packages/a.dist-infoextra/METADATA": false,
	} {
		assert.Equal(t, want, IsPythonMetadataPath(p), p)
	}
}

// Synthetic: Depends forms the dpkg static filter must recognise. The
// "python3:any" and Pre-Depends forms are measured on ubuntu:24.04 (ufw
// depends on "python3:any"; python3.12 on "python3.12-minimal (= ...)").
func TestDpkgDependsOnPython(t *testing.T) {
	for dep, want := range map[string]bool{
		"iptables, ucf, python3:any, debconf (>= 0.5) | debconf-2.0": true,
		"python3:any (>= 3.9~)":                 true,
		"python3 | python3-foo":                 true,
		"libfoo, python3-foo | python3":         true,
		"python3-minimal (= 3.12.3-0ubuntu2.1)": true,
		"python3.11":                            true,
		"python, libc6":                         true,
		"python2":                               true,
		"pypy3":                                 true,
		"libc6 (>= 2.38), zlib1g":               false,
		"python3-requests":                      false,
		"":                                      false,
	} {
		assert.Equal(t, want, dpkgDependsOnPython(dep), dep)
	}
	assert.True(t, dpkgNameIsPythonRelated("python3-requests"))
	assert.True(t, dpkgNameIsPythonRelated("libpython3.12-stdlib"))
	assert.True(t, dpkgNameIsPythonRelated("pypy3"))
	assert.False(t, dpkgNameIsPythonRelated("ufw"))
}

// Measured: the ufw file list of an ubuntu:24.04 container, 2026-12-02,
// trimmed to a few entries.
func TestParseDpkgListPythonPaths(t *testing.T) {
	got := parseDpkgListPythonPaths(readFixture(t, "dpkg-info-ufw-ubuntu2404.list"))
	assert.Equal(t, []string{
		"/usr/lib/python3/dist-packages/ufw-0.36.2.egg-info",
		"/usr/lib/python3/dist-packages/ufw-0.36.2.egg-info/PKG-INFO",
		"/usr/lib/python3/dist-packages/ufw-0.36.2.egg-info/dependency_links.txt",
		"/usr/lib/python3/dist-packages/ufw-0.36.2.egg-info/top_level.txt",
	}, got)
}

// Measured: the ufw paragraph of /var/lib/dpkg/status on ubuntu:24.04
// (Depends: ... python3:any ...), 2026-12-02, plus a package that depends on
// neither and a Python library.
// ownerConn answers the ownership commands with fixed output and has an
// in-memory filesystem. Without commands it only offers files. A command
// listed in cmds gets its own answer; every other one gets out, stderr and
// exit.
type ownerConn struct {
	shared.Connection
	fs         afero.Fs
	noCommands bool
	out        string
	stderr     string
	exit       int
	cmds       map[string]ownerCmd
	ran        []string
}

type ownerCmd struct {
	out  string
	exit int
}

func (c *ownerConn) FileSystem() afero.Fs { return c.fs }
func (c *ownerConn) Capabilities() shared.Capabilities {
	if c.noCommands {
		return shared.Capability_File
	}
	return shared.Capability_File | shared.Capability_RunCommand
}

func (c *ownerConn) RunCommand(command string) (*shared.Command, error) {
	c.ran = append(c.ran, command)
	if r, ok := c.cmds[command]; ok {
		return &shared.Command{Command: command, Stdout: bytes.NewBufferString(r.out), Stderr: &bytes.Buffer{}, ExitStatus: r.exit}, nil
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(c.out), Stderr: bytes.NewBufferString(c.stderr), ExitStatus: c.exit}, nil
}

func newOwnerConn(t *testing.T) *ownerConn {
	t.Helper()
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	return &ownerConn{Connection: base, fs: afero.NewMemMapFs()}
}

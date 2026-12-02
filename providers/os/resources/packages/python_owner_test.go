// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"os"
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

// Measured: rpm -qa --qf '[%{=NAME}\t%{FILENAMES}\n]' | grep -E
// '\.(dist|egg)-info(/|$)' in an amazonlinux:2023 container with python3-jwt
// and python3-requests installed, 2026-12-02. python3-jwt and
// python3-jwt+crypto both list the PyJWT dist-info.
func TestParseRpmPythonOwners_AmazonLinux2023(t *testing.T) {
	idx := ParseRpmPythonOwners(readFixture(t, "rpm-python-owners-amazonlinux2023.txt"))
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
	idx := ParseRpmPythonOwners("python3-six\t/usr/lib/python3.9/site-packages/six-1.16.0-py3.9.egg-info\n" +
		"warning: something\n" +
		"notabsolute\tusr/lib/x.dist-info\n" +
		"bad name\t/usr/lib/y.dist-info\n" +
		"python3-x\t/usr/lib/python3.9/site-packages/x/__init__.py\n\n")
	assert.Equal(t, 1, idx.Len(), "single-file egg-info is kept, everything else dropped")

	empty := ParseRpmPythonOwners("")
	assert.Equal(t, OwnershipComplete, empty.Completeness(), "no output means no Python metadata is owned")
	_, state := empty.Lookup("/usr/lib/python3/site-packages/a.dist-info/METADATA")
	assert.Equal(t, OwnerNone, state)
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

	// merging keeps the lower completeness
	m := NewPythonOwnership(OwnershipComplete)
	m.Merge(NewPythonOwnership(OwnershipPartial))
	assert.Equal(t, OwnershipPartial, m.Completeness())
}

// Synthetic: dpkg records /usr/lib, the Python resource sees /lib on a
// merged-usr system.
func TestPythonLookupPaths(t *testing.T) {
	fs := afero.NewMemMapFs()
	got := PythonLookupPaths(fs, "/lib/python3/dist-packages/a-1.dist-info/METADATA")
	assert.Equal(t, "/lib/python3/dist-packages/a-1.dist-info/METADATA", got[0])
	assert.Contains(t, got, "/usr/lib/python3/dist-packages/a-1.dist-info/METADATA", "no link reader: /lib is tried under /usr")
	assert.Contains(t, got, "/usr/lib/python3/dist-packages/a-1.dist-info", "the metadata directory follows its file")

	idx := NewPythonOwnership(OwnershipComplete)
	idx.Add("/usr/lib/python3/dist-packages/a-1.dist-info/METADATA", "python3-a")
	owner, state := idx.Lookup(got...)
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-a", owner)

	// a single-file egg-info has no directory form
	got = PythonLookupPaths(nil, "/usr/lib/python3/dist-packages/b-1.egg-info")
	assert.Equal(t, []string{"/usr/lib/python3/dist-packages/b-1.egg-info"}, got)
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
// in-memory filesystem. Without commands it only offers files.
type ownerConn struct {
	shared.Connection
	fs         afero.Fs
	noCommands bool
	out        string
	stderr     string
	exit       int
	ran        []string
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
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(c.out), Stderr: bytes.NewBufferString(c.stderr), ExitStatus: c.exit}, nil
}

func newOwnerConn(t *testing.T) *ownerConn {
	t.Helper()
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	return &ownerConn{Connection: base, fs: afero.NewMemMapFs()}
}

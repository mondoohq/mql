// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

func TestDpkgParser(t *testing.T) {
	pf := &inventory.Platform{
		Name:    "ubuntu",
		Version: "18.04",
		Arch:    "x86_64",
		Family:  []string{"debian", "linux", "unix", "os"},
		Labels: map[string]string{
			"distro-id": "ubuntu",
		},
	}

	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/packages_dpkg.toml"))
	require.NoError(t, err)
	f, err := mock.FileSystem().Open("/var/lib/dpkg/status")
	require.NoError(t, err)
	defer f.Close()

	m, err := ParseDpkgPackages(pf, f)
	require.NoError(t, err)
	assert.Equal(t, 10, len(m), "detected the right amount of packages")

	p := Package{
		Name:    "fdisk",
		Version: "2.31.1-0.4ubuntu3.1",
		Arch:    "amd64",
		Status:  "install ok installed",
		Origin:  "util-linux",
		Description: `collection of partitioning utilities
This package contains the classic fdisk, sfdisk and cfdisk partitioning
utilities from the util-linux suite.

The utilities included in this package allow you to partition
your hard disk. The utilities supports both modern and legacy
partition tables (eg. GPT, MBR, etc).

The fdisk utility is the classical text-mode utility.
The cfdisk utility gives a more userfriendly curses based interface.
The sfdisk utility is mostly for automation and scripting uses.`,
		PUrl: "pkg:deb/ubuntu/fdisk@2.31.1-0.4ubuntu3.1?arch=amd64&distro=ubuntu-18.04",
		CPEs: []string{
			"cpe:2.3:a:fdisk:fdisk:2.31.1-0.4ubuntu3.1:*:*:*:*:*:amd64:*",
			"cpe:2.3:a:fdisk:fdisk:2.31.1-0.4ubuntu3.1:*:*:*:*:*:*:*",
		},
		Format:             "deb",
		maintainer:         "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>",
		originalMaintainer: "LaMont Jones <lamont@debian.org>",
		FilesAvailable:     PkgFilesAsync,
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	p = Package{
		Name:    "libaudit1",
		Version: "1:2.4-1+b1",
		// The version dpkg writes carries the epoch, and Epoch carries it on
		// its own too, the same pairing the rpm reader produces. It reaches
		// the epoch qualifier of the purl and the update component of the CPE.
		Epoch:  "1",
		Arch:   "amd64",
		Status: "install ok installed",
		Origin: "audit (1:2.4-1)",
		Description: `Dynamic library for security auditing
The audit-libs package contains the dynamic libraries needed for
applications to use the audit framework. It is used to monitor systems for
security related events.`,
		PUrl: "pkg:deb/ubuntu/libaudit1@1:2.4-1%2Bb1?arch=amd64&distro=ubuntu-18.04&epoch=1",
		CPEs: []string{
			"cpe:2.3:a:libaudit1:libaudit1:2.4-1\\+b1:1:*:*:*:*:amd64:*",
			"cpe:2.3:a:libaudit1:libaudit1:2.4-1\\+b1:1:*:*:*:*:*:*",
		},
		Format:         "deb",
		maintainer:     "Laurent Bigonville <bigon@debian.org>",
		FilesAvailable: PkgFilesAsync,
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	p = Package{
		Name:    "libss2",
		Version: "1.44.1-1",
		Arch:    "amd64",
		Status:  "install ok installed",
		Origin:  "e2fsprogs",
		Description: `command-line interface parsing library
libss provides a simple command-line interface parser which will
accept input from the user, parse the command into an argv argument
vector, and then dispatch it to a handler function.

It was originally inspired by the Multics SubSystem library.`,
		PUrl: "pkg:deb/ubuntu/libss2@1.44.1-1?arch=amd64&distro=ubuntu-18.04",
		CPEs: []string{
			"cpe:2.3:a:libss2:libss2:1.44.1-1:*:*:*:*:*:amd64:*",
			"cpe:2.3:a:libss2:libss2:1.44.1-1:*:*:*:*:*:*:*",
		},
		Format:             "deb",
		maintainer:         "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>",
		originalMaintainer: "Theodore Y. Ts'o <tytso@mit.edu>",
		FilesAvailable:     PkgFilesAsync,
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	// fetch package files
	mgr := &DebPkgManager{
		conn:     mock,
		platform: pf,
	}
	pkgFiles, err := mgr.Files(p.Name, p.Version, p.Arch)
	require.NoError(t, err)
	assert.Equal(t, 1, len(pkgFiles), "detected the right amount of package files")
	assert.Contains(t, pkgFiles, FileRecord{Path: "/var/lib/dpkg/info/libss2:amd64.list"})
}

func TestDpkgParserStatusD(t *testing.T) {
	pf := &inventory.Platform{
		Name:    "ubuntu",
		Version: "18.04",
		Arch:    "x86_64",
		Family:  []string{"debian", "linux", "unix", "os"},
		Labels: map[string]string{
			"distro-id": "ubuntu",
		},
	}

	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/packages_dpkg_statusd.toml"))
	require.NoError(t, err)
	f, err := mock.FileSystem().Open("/var/lib/dpkg/status.d/base")
	require.NoError(t, err)
	defer f.Close()

	m, err := ParseDpkgPackages(pf, f)
	require.NoError(t, err)
	assert.Equal(t, 1, len(m), "detected the right amount of packages")

	p := Package{
		Name:    "base-files",
		Version: "9.9+deb9u11",
		Arch:    "amd64",
		Description: `Debian base system miscellaneous files
This package contains the basic filesystem hierarchy of a Debian system, and
several important miscellaneous files, such as /etc/debian_version,
/etc/host.conf, /etc/issue, /etc/motd, /etc/profile, and others,
and the text of several common licenses in use on Debian systems.`,
		PUrl: "pkg:deb/ubuntu/base-files@9.9%2Bdeb9u11?arch=amd64&distro=ubuntu-18.04",
		CPEs: []string{
			"cpe:2.3:a:base-files:base-files:9.9\\+deb9u11:*:*:*:*:*:amd64:*",
			"cpe:2.3:a:base-files:base-files:9.9\\+deb9u11:*:*:*:*:*:*:*",
		},
		Format:         "deb",
		maintainer:     "Santiago Vila <sanvila@debian.org>",
		FilesAvailable: PkgFilesAsync,
	}
	assert.Contains(t, m, p, "fdisk detected")
}

func TestDpkgUpdateParser(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/updates_dpkg.toml"))
	require.NoError(t, err)
	c, err := mock.RunCommand(aptUpgradeDryRunCmd)
	require.NoError(t, err)
	assert.Nil(t, err)

	m, err := ParseDpkgUpdates(c.Stdout)
	assert.Nil(t, err)
	assert.Equal(t, 13, len(m), "detected the right amount of package updates")

	update := m["base-files"]
	assert.Equal(t, "base-files", update.Name, "pkg name detected")
	assert.Equal(t, "10.1ubuntu2", update.Version, "pkg version detected")
	assert.Equal(t, "10.1ubuntu2.1", update.Available, "pkg available version detected")

	update = m["ncurses-bin"]
	assert.Equal(t, "ncurses-bin", update.Name, "pkg name detected")
	assert.Equal(t, "6.1-1ubuntu1", update.Version, "pkg version detected")
	assert.Equal(t, "6.1-1ubuntu1.18.04", update.Available, "pkg available version detected")
}

func TestParseDpkgCopyrightLicense(t *testing.T) {
	fs := afero.NewMemMapFs()

	// DEP-5 copyright with header License: (rare but valid).
	const headerOnly = `Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: bash
Source: https://www.gnu.org/software/bash/
License: GPL-3+
`
	require.NoError(t, afero.WriteFile(fs, "/usr/share/doc/bash/copyright", []byte(headerOnly), 0o644))

	// DEP-5 with License: only in the first Files: paragraph — the
	// common case for Debian/Ubuntu packages like apt and base-files.
	const filesParagraph = `Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: apt
Source: https://salsa.debian.org/apt-team/apt

Files: *
Copyright: 1997, 1998, 1999, Jason Gilmore <jgg@debian.org>
License: GPL-2+
 This program is free software; you can redistribute it and/or modify
 it under the terms of the GNU General Public License...
`
	require.NoError(t, afero.WriteFile(fs, "/usr/share/doc/apt/copyright", []byte(filesParagraph), 0o644))

	// Free-form copyright (older packages) with no License: field at
	// all — just a pointer to common-licenses.
	const freeform = `This package was debianized by John Doe <john@example.org>.
See /usr/share/common-licenses/GPL-2 for the full license text.
`
	require.NoError(t, afero.WriteFile(fs, "/usr/share/doc/legacy/copyright", []byte(freeform), 0o644))

	assert.Equal(t, "GPL-3+", ParseDpkgCopyrightLicense(fs, "bash"))
	assert.Equal(t, "GPL-2+", ParseDpkgCopyrightLicense(fs, "apt"),
		"License: in the first Files: paragraph (typical Ubuntu/Debian shape) must be surfaced")
	assert.Equal(t, "", ParseDpkgCopyrightLicense(fs, "legacy"))
	assert.Equal(t, "", ParseDpkgCopyrightLicense(fs, "missing"))
	assert.Equal(t, "", ParseDpkgCopyrightLicense(fs, ""))
	assert.Equal(t, "", ParseDpkgCopyrightLicense(nil, "bash"))
}

// A line longer than bufio.Scanner's 64KB default used to end the scan, and
// every package behind it was dropped while the parser still reported success.
func TestDpkgLongLineDoesNotTruncate(t *testing.T) {
	pf := &inventory.Platform{Name: "ubuntu", Version: "24.04", Arch: "amd64"}

	var buf bytes.Buffer
	buf.WriteString("Package: first\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n")
	buf.WriteString("Package: huge\nStatus: install ok installed\nVersion: 2.0\nArchitecture: amd64\n")
	buf.WriteString("Depends: " + strings.Repeat("libfoo (>= 1.0), ", 6000) + "libbar\n\n")
	buf.WriteString("Package: last\nStatus: install ok installed\nVersion: 3.0\nArchitecture: amd64\n\n")

	pkgs, err := ParseDpkgPackages(pf, bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)

	names := make([]string, len(pkgs))
	for i := range pkgs {
		names[i] = pkgs[i].Name
	}
	assert.Equal(t, []string{"first", "huge", "last"}, names)
}

// Past the raised cap the read still stops, and a short package list must not
// be handed back as a successful parse.
func TestDpkgOverlongLineIsAnError(t *testing.T) {
	pf := &inventory.Platform{Name: "ubuntu", Version: "24.04", Arch: "amd64"}

	var buf bytes.Buffer
	buf.WriteString("Package: first\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n")
	buf.WriteString("Package: huge\nDepends: " + strings.Repeat("x", dpkgMaxLine+1) + "\n\n")
	buf.WriteString("Package: last\nStatus: install ok installed\nVersion: 3.0\nArchitecture: amd64\n\n")

	pkgs, err := ParseDpkgPackages(pf, bytes.NewReader(buf.Bytes()))
	require.Error(t, err)
	assert.Nil(t, pkgs, "a partial inventory must not be reported as a complete one")
	assert.Contains(t, err.Error(), "could not read the dpkg status stream to its end")
}

// The trailing add() is guarded now, which must not cost the last package of a
// stream that ends without an empty line.
func TestDpkgLastPackage(t *testing.T) {
	pf := &inventory.Platform{Name: "ubuntu", Version: "24.04", Arch: "amd64"}
	status := "Package: first\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n" +
		"Package: last\nStatus: install ok installed\nVersion: 2.0\nArchitecture: amd64\n"

	pkgs, err := ParseDpkgPackages(pf, bytes.NewReader([]byte(status)))
	require.NoError(t, err)
	require.Len(t, pkgs, 2)
	assert.Equal(t, "last", pkgs[1].Name)

	// and the same stream closed with an empty line
	pkgs, err = ParseDpkgPackages(pf, bytes.NewReader([]byte(status+"\n")))
	require.NoError(t, err)
	require.Len(t, pkgs, 2)
	assert.Equal(t, "last", pkgs[1].Name)
}

// The first package of a status file used to start from a zero Package, so
// it reported no files at all while every later package read its list. In
// ubuntu:22.04 that package is adduser (Architecture: all), whose
// /var/lib/dpkg/info/adduser.list exists. Every package must read its list.
func TestDpkgFirstPackageHasFiles(t *testing.T) {
	pf := &inventory.Platform{Name: "ubuntu", Version: "22.04", Arch: "arm64"}
	status := "Package: adduser\nStatus: install ok installed\nVersion: 3.118ubuntu5\nArchitecture: all\n\n" +
		"Package: apt\nStatus: install ok installed\nVersion: 2.4.13\nArchitecture: arm64\n\n"

	pkgs, err := ParseDpkgPackages(pf, bytes.NewReader([]byte(status)))
	require.NoError(t, err)
	require.Len(t, pkgs, 2)
	for _, p := range pkgs {
		assert.Equal(t, PkgFilesAsync, p.FilesAvailable, p.Name)
	}

	// a status.d file holds a single package, which is also the first one
	pkgs, err = ParseDpkgPackages(pf, bytes.NewReader([]byte("Package: base-files\nStatus: install ok installed\nVersion: 12.4\nArchitecture: arm64\n")))
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, PkgFilesAsync, pkgs[0].FilesAvailable)
}

// The trailing add() used to run on an empty package for every stream that
// ends with an empty line, which is every healthy host, and logged it as
// ignored. Nothing was lost, but the debug log said otherwise once per parse.
func TestDpkgNoSpuriousIgnoreLog(t *testing.T) {
	pf := &inventory.Platform{Name: "ubuntu", Version: "24.04", Arch: "amd64"}
	status := "Package: first\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n"

	// The parser logs through the process-wide zerolog logger, so observing
	// what it writes means swapping that logger for the duration of this test.
	// No test in this package runs in parallel and the parser logs from the
	// calling goroutine only, so nothing else can read the logger while it is
	// swapped. If a parallel test is ever added here, this has to move to a
	// logger passed into the parser rather than the global one.
	var out bytes.Buffer
	origLogger := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = origLogger }()

	pkgs, err := ParseDpkgPackages(pf, bytes.NewReader([]byte(status)))
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.NotContains(t, out.String(), "ignored deb packages since information is missing")
}

// Both shapes that used to cost a package its description, in the form they
// appear on a real host: libc6 carries a colon in its summary, and
// gpg-wks-client carries one in a continuation line.
func TestDpkgParserDescriptionWithColons(t *testing.T) {
	pf := &inventory.Platform{Name: "ubuntu", Version: "24.04", Arch: "amd64"}

	status := `Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.39-0ubuntu8.6
Description: GNU C Library: Shared libraries
 Contains the standard libraries that are used by nearly all programs on
 the system. This package includes shared versions of the standard C library
 and the standard math library, as well as many others.

Package: gpg-wks-client
Status: install ok installed
Architecture: amd64
Version: 2.4.4-2ubuntu17
Description: GNU privacy guard - Web Key Service client
 GnuPG is GNU's tool for secure communication and data storage.
 For more information see: https://wiki.gnupg.org/WKS
 It is a tool to provide digital encryption.
`

	pkgs, err := ParseDpkgPackages(pf, bytes.NewReader([]byte(status)))
	require.NoError(t, err)
	require.Len(t, pkgs, 2)

	// The summary keeps the colon that used to be read as the separator, and
	// the continuation lines that used to be dropped with it are still here.
	assert.Equal(t, `GNU C Library: Shared libraries
Contains the standard libraries that are used by nearly all programs on
the system. This package includes shared versions of the standard C library
and the standard math library, as well as many others.`, pkgs[0].Description)

	// A continuation line is a continuation whatever it contains, so the
	// description does not end at the colon in the middle of it.
	assert.Equal(t, `GNU privacy guard - Web Key Service client
GnuPG is GNU's tool for secure communication and data storage.
For more information see: https://wiki.gnupg.org/WKS
It is a tool to provide digital encryption.`, pkgs[1].Description)
}

// Debian policy 5.6.13: a continuation line of only " ." is an empty line,
// and only the single leading space that marks a continuation is dropped, so
// list indentation survives.
func TestDpkgParserDescriptionParagraphs(t *testing.T) {
	pf := &inventory.Platform{Name: "debian", Version: "13", Arch: "arm64"}

	// Measured: apt 3.0.4 on a Debian 13 container, 2026-12-04
	// (dpkg-query -W -f '${Description}' apt). Debian 12 (apt 2.6.2) and
	// Ubuntu 24.04 and 26.04 carry the same paragraph and list layout.
	status := `Package: apt
Status: install ok installed
Architecture: arm64
Version: 3.0.4
Description: commandline package manager
 This package provides commandline tools for searching and
 managing as well as querying information about packages
 as a low-level access to all features of the libapt-pkg library.
 .
 These include:
  * apt-get for retrieval of packages and information about them
    from authenticated sources and for installation, upgrade and
    removal of packages together with their dependencies
  * apt-cache for querying available information about installed
    as well as installable packages
  * apt-cdrom to use removable media as a source for packages
  * apt-config as an interface to the configuration settings
  * apt-extracttemplates is used by debconf to prompt for configuration
    questions before installation.

Package: synthetic
Status: install ok installed
Architecture: all
Version: 1.0
Description: tab continuation and trailing blanks
	tab-marked continuation line
 trailing blanks are dropped   
	.
 last line
`

	pkgs, err := ParseDpkgPackages(pf, bytes.NewReader([]byte(status)))
	require.NoError(t, err)
	require.Len(t, pkgs, 2)

	// Expected: the dpkg-query output above passed through
	// sed '1!s/^ //; s/^\.$//' on the same host.
	assert.Equal(t, `commandline package manager
This package provides commandline tools for searching and
managing as well as querying information about packages
as a low-level access to all features of the libapt-pkg library.

These include:
 * apt-get for retrieval of packages and information about them
   from authenticated sources and for installation, upgrade and
   removal of packages together with their dependencies
 * apt-cache for querying available information about installed
   as well as installable packages
 * apt-cdrom to use removable media as a source for packages
 * apt-config as an interface to the configuration settings
 * apt-extracttemplates is used by debconf to prompt for configuration
   questions before installation.`, pkgs[0].Description)

	// Synthetic: deb822 allows a tab to mark a continuation, and a "."
	// paragraph line marked by one; no target showed either.
	assert.Equal(t, `tab continuation and trailing blanks
tab-marked continuation line
trailing blanks are dropped

last line`, pkgs[1].Description)
}

func TestDpkgControlField(t *testing.T) {
	// A field name carries neither space nor colon, so the first colon ends it,
	// and a line starting with a space or a tab continues the field above it.
	tests := []struct {
		line  string
		key   string
		value string
		ok    bool
	}{
		{"Package: bash", "Package", "bash", true},
		// the epoch colon has no whitespace after it, so it is not a split point
		{"Version: 2:5.2-2ubuntu1", "Version", "2:5.2-2ubuntu1", true},
		{"Depends: libc6 (>= 2.34), libtinfo6", "Depends", "libc6 (>= 2.34), libtinfo6", true},
		// A colon inside the value is part of the value. Reading the last one
		// as the separator is what used to leave every package whose summary
		// carries a colon -- libc6 among them -- with no description at all.
		{"Description: the GNU shell: a thing", "Description", "the GNU shell: a thing", true},
		{"Description: GNU C Library: Shared libraries", "Description", "GNU C Library: Shared libraries", true},
		{"Field:\tvalue", "Field", "value", true},
		{"Field:  padded", "Field", " padded", true},
		// no whitespace after the colon
		{"a:b", "", "", false},
		// nothing after the whitespace
		{"a: ", "", "", false},
		// nothing before the colon
		{": b", "", "", false},
		// continuation lines carry no field, whatever they contain
		{" /etc/bash.bashrc 1234", "", "", false},
		{" For more information see: https://wiki.gnupg.org/WKS", "", "", false},
		{"\tindented continuation: with a colon", "", "", false},
		{"Conffiles:", "", "", false},
		{"", "", "", false},
		// multi-byte runes around the split point
		{"Maintainer: Ubuntu Developers <foo@example.org>", "Maintainer", "Ubuntu Developers <foo@example.org>", true},
		{"Nameé: valué", "Nameé", "valué", true},
	}
	for _, test := range tests {
		key, value, ok := dpkgControlField([]byte(test.line))
		assert.Equal(t, test.ok, ok, "match for %q", test.line)
		assert.Equal(t, test.key, string(key), "key for %q", test.line)
		assert.Equal(t, test.value, string(value), "value for %q", test.line)
	}
}

// dpkgBenchStatus builds a status stream in the shape of /var/lib/dpkg/status.
func dpkgBenchStatus(pkgCount int) []byte {
	var buf bytes.Buffer
	for i := range pkgCount {
		name := "package-" + strconv.Itoa(i)
		buf.WriteString("Package: " + name + "\n")
		buf.WriteString("Status: install ok installed\n")
		buf.WriteString("Priority: optional\n")
		buf.WriteString("Section: utils\n")
		buf.WriteString("Installed-Size: " + strconv.Itoa(100+i) + "\n")
		buf.WriteString("Maintainer: Ubuntu Developers <foo@example.org>\n")
		buf.WriteString("Architecture: amd64\n")
		buf.WriteString("Source: " + name + "-src\n")
		buf.WriteString("Version: 1." + strconv.Itoa(i) + "-2ubuntu1\n")
		buf.WriteString("Depends: libc6 (>= 2.34), libtinfo6 (>= 6), libselinux1 (>= 3.1)\n")
		buf.WriteString("Description: short summary for " + name + "\n")
		for j := range 6 {
			buf.WriteString(" continuation line " + strconv.Itoa(j) + " of the long description\n")
		}
		buf.WriteString("Original-Maintainer: Debian Developers <bar@example.org>\n")
		buf.WriteString("Homepage: https://example.org/" + name + "\n")
		buf.WriteString("\n")
	}
	return buf.Bytes()
}

func BenchmarkParseDpkgPackages(b *testing.B) {
	data := dpkgBenchStatus(1600)
	pf := &inventory.Platform{Name: "ubuntu", Version: "24.04", Arch: "amd64"}

	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkgs, err := ParseDpkgPackages(pf, bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
		if len(pkgs) != 1600 {
			b.Fatalf("expected 1600 packages, got %d", len(pkgs))
		}
	}
}

// TestParseDpkgUpdatesArch reads `apt-get upgrade --dry-run` captured from a
// live Ubuntu 24.04 host on 2026-09-18, where apt listed 31 upgradable
// packages and mql reported `outdated` 0.
//
// The cause was the missing Arch: packages.list keys available updates by
// "<name>/<arch>", so an update parsed without one is looked up as
// "libc6/amd64" against a map holding "libc6/" and never matches.
func TestParseDpkgUpdatesArch(t *testing.T) {
	f, err := os.Open("./testdata/apt-ubuntu2404.txt")
	require.NoError(t, err)
	defer f.Close()

	m, err := ParseDpkgUpdates(f)
	require.NoError(t, err)
	assert.Len(t, m, 31, "apt printed 31 Inst lines")

	libc, ok := m["libc6"]
	require.True(t, ok)
	assert.Equal(t, "2.39-0ubuntu8.8", libc.Version)
	assert.Equal(t, "2.39-0ubuntu8.9", libc.Available)
	assert.Equal(t, "amd64", libc.Arch)

	// an Architecture: all package reports "all", which is what dpkg records
	// for it too, so the join key still matches
	mnc, ok := m["motd-news-config"]
	require.True(t, ok)
	assert.Equal(t, "all", mnc.Arch)

	// every entry must carry an arch, or its join silently fails
	for name, u := range m {
		assert.NotEmpty(t, u.Arch, "package %s has no arch", name)
	}
}

func TestParseDpkgUpdatesLineShapes(t *testing.T) {
	in := strings.Join([]string{
		// trailing "because of" group must not be read as the arch
		`Inst libperl5.38t64 [5.38.2-3.2ubuntu0.4] (5.38.2-3.2ubuntu0.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) [perl:amd64 ]`,
		// single origin, no trailing group
		`Inst liblzma5 [5.4.1-1+deb12u1] (5.4.1-1+deb12u2 Debian-Security:12/oldstable-security [amd64])`,
		// an epoch in both versions: the enumerated character classes this
		// regex replaced had no ':' and dropped the line entirely
		`Inst tar [1:1.34+dfsg-1] (1:1.34+dfsg-1.1 Debian:12/stable [amd64])`,
		// Conf lines are not upgrades
		`Conf liblzma5 (5.4.1-1+deb12u2 Debian-Security:12/oldstable-security [amd64])`,
		`Reading package lists...`,
	}, "\n")

	m, err := ParseDpkgUpdates(strings.NewReader(in))
	require.NoError(t, err)
	require.Len(t, m, 3)

	assert.Equal(t, "amd64", m["libperl5.38t64"].Arch)
	assert.Equal(t, "5.38.2-3.2ubuntu0.6", m["libperl5.38t64"].Available)
	assert.Equal(t, "amd64", m["liblzma5"].Arch)
	assert.Equal(t, "1:1.34+dfsg-1", m["tar"].Version)
	assert.Equal(t, "1:1.34+dfsg-1.1", m["tar"].Available)
	_, isConf := m["Conf"]
	assert.False(t, isConf)
}

func TestEpochFromVersion(t *testing.T) {
	tests := []struct {
		version string
		want    string
		why     string
	}{
		{"1:2.38.1-5+deb12u3", "1", "bsdutils on debian 12"},
		{"2:6.2.1+dfsg1-1.1", "2", "libgmp10 on debian 12"},
		{"1:4.13+dfsg1-1+deb12u2", "1", "login on debian 12"},
		{"10:1.0-1", "10", "epoch is not limited to one digit"},
		{"3.134", "", "no epoch"},
		{"5.2.15-2+b13", "", "no epoch"},
		{"0:1.0-1", "", "an explicit zero epoch is no epoch, as for rpm"},
		{"00:1.0-1", "", "still zero"},
		{"", "", "empty version"},
		{":1.0-1", "", "nothing before the colon is not an epoch"},
		// An upstream_version may contain a colon only when an epoch is
		// present, so a non-numeric run before the first colon is part of the
		// version rather than an epoch.
		{"1.0:beta-1", "", "non-numeric before the colon"},
		{"abc:1.0-1", "", "non-numeric before the colon"},
		{"1a:1.0-1", "", "not all digits before the colon"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, epochFromVersion(tt.version), "%s (%s)", tt.version, tt.why)
	}
}

// TestDpkgParserEpoch pins that an epoch-bearing deb package reports the epoch
// on its own field, keeps the epoch inside version the way rpm does, and
// carries the epoch qualifier on its purl. Removing the epochFromVersion call
// in ParseDpkgPackages makes every assertion but the version one fail.
func TestDpkgParserEpoch(t *testing.T) {
	pf := &inventory.Platform{
		Name:    "debian",
		Version: "12",
		Arch:    "arm64",
		Family:  []string{"debian", "linux", "unix", "os"},
		Labels:  map[string]string{"distro-id": "debian"},
	}

	// Real stanzas from a debian:12 container.
	status := strings.Join([]string{
		"Package: bsdutils",
		"Status: install ok installed",
		"Architecture: arm64",
		"Version: 1:2.38.1-5+deb12u3",
		"",
		"Package: adduser",
		"Status: install ok installed",
		"Architecture: all",
		"Version: 3.134",
		"",
	}, "\n")

	m, err := ParseDpkgPackages(pf, strings.NewReader(status))
	require.NoError(t, err)
	require.Len(t, m, 2)

	assert.Equal(t, "bsdutils", m[0].Name)
	assert.Equal(t, "1", m[0].Epoch)
	assert.Equal(t, "1:2.38.1-5+deb12u3", m[0].Version, "version keeps the epoch, as it does for rpm")
	assert.Contains(t, m[0].PUrl, "epoch=1")

	assert.Equal(t, "adduser", m[1].Name)
	assert.Empty(t, m[1].Epoch)
	assert.NotContains(t, m[1].PUrl, "epoch=")
}

func TestParseDpkgPackages_RemovedPackagesAreNotInstalled(t *testing.T) {
	status := "Package: kept\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n" +
		"Package: removed\nStatus: deinstall ok config-files\nVersion: 2.0\nArchitecture: amd64\n\n" +
		"Package: purged\nStatus: purge ok not-installed\nVersion: 3.0\nArchitecture: amd64\n\n" +
		"Package: unpacked\nStatus: install ok unpacked\nVersion: 4.0\nArchitecture: amd64\n"
	pf := &inventory.Platform{Name: "ubuntu", Version: "24.04", Arch: "amd64", Family: []string{"debian", "linux"}}
	pkgs, err := ParseDpkgPackages(pf, strings.NewReader(status))
	require.NoError(t, err)
	var names []string
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	assert.Equal(t, []string{"kept", "unpacked"}, names)
}

// dpkgListConn answers dpkgListMtimesCmd with a fixed output and counts how
// often it is asked. Every other command goes to the wrapped connection.
type dpkgListConn struct {
	shared.Connection
	out   string
	exit  int
	calls int
}

func (c *dpkgListConn) RunCommand(command string) (*shared.Command, error) {
	if command != dpkgListMtimesCmd {
		return c.Connection.RunCommand(command)
	}
	c.calls++
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(c.out), Stderr: &bytes.Buffer{}, ExitStatus: c.exit}, nil
}

// dpkgImageConn is a container image: files only, no command execution.
type dpkgImageConn struct {
	shared.Connection
	fs afero.Fs
}

func (c *dpkgImageConn) FileSystem() afero.Fs              { return c.fs }
func (c *dpkgImageConn) Capabilities() shared.Capabilities { return shared.Capability_FileSearch }

// Measured: dpkgListMtimesCmd in a php:8.3-apache container (Debian 13.7,
// arm64), 2026-11-27, filtered to these packages. libc6 and zlib1g are
// Multi-Arch: same, tzdata is Architecture: all.
const deb13Arm64ListMtimes = `1792531975.0000000000 tzdata.list
1792531975.0000000000 zlib1g:arm64.list
1792531975.0000000000 libc6:arm64.list
1792531975.0000000000 base-files.list
1792542810.0000000000 apache2.list
1792542128.0000000000 curl.list
`

// Files answers every package from one listing of /var/lib/dpkg/info. The
// mock filesystem holds none of the lists, so a lookup by stat would find
// nothing.
func TestDebPkgManagerFilesFromInfoListing(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	conn := &dpkgListConn{Connection: base, out: deb13Arm64ListMtimes}
	pm := &DebPkgManager{conn: conn, platform: &inventory.Platform{Name: "debian", Arch: "arm64"}}

	paths := func(name, arch string) []string {
		files, err := pm.Files(name, "", arch)
		require.NoError(t, err)
		res := []string{}
		for _, f := range files {
			res = append(res, f.Path)
		}
		return res
	}
	assert.Equal(t, []string{"/var/lib/dpkg/info/curl.list"}, paths("curl", "arm64"))
	assert.Equal(t, []string{"/var/lib/dpkg/info/libc6:arm64.list"}, paths("libc6", "arm64"))
	assert.Equal(t, []string{"/var/lib/dpkg/info/tzdata.list"}, paths("tzdata", "all"))
	assert.Equal(t, []string{"/var/lib/dpkg/info/base-files.list"}, paths("base-files", ""))
	assert.Empty(t, paths("not-installed", "arm64"))
	assert.Equal(t, 1, conn.calls, "one listing serves every package")
}

// Synthetic: a host where the listing fails (no GNU find); no target showed
// this. Files then looks for each list by name, as it did before.
func TestDebPkgManagerFilesWithoutListing(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/var/lib/dpkg/info/curl.list":            {Content: "/usr/bin/curl\n"},
			"/var/lib/dpkg/info/libc6:arm64.list":     {Content: "/usr/lib/aarch64-linux-gnu/libc.so.6\n"},
			"/var/lib/dpkg/info/libc6:armhf.list":     {Content: "/usr/lib/arm-linux-gnueabihf/libc.so.6\n"},
			"/var/lib/dpkg/info/tzdata.md5sums":       {Content: ""},
			"/var/lib/dpkg/info/base-files.conffiles": {Content: ""},
		},
	}))
	require.NoError(t, err)
	conn := &dpkgListConn{Connection: base, exit: 1}
	pm := &DebPkgManager{conn: conn, platform: &inventory.Platform{Name: "debian", Arch: "arm64"}}

	files, err := pm.Files("curl", "", "arm64")
	require.NoError(t, err)
	assert.Equal(t, []FileRecord{{Path: "/var/lib/dpkg/info/curl.list"}}, files)

	files, err = pm.Files("libc6", "", "arm64")
	require.NoError(t, err)
	assert.Equal(t, []FileRecord{{Path: "/var/lib/dpkg/info/libc6:arm64.list"}}, files)

	files, err = pm.Files("tzdata", "", "all")
	require.NoError(t, err)
	assert.Empty(t, files)
	assert.Equal(t, 1, conn.calls, "a failed listing is not retried per package")
}

// An image with both /var/lib/dpkg/status and status.d, the shape some
// hardened Debian base images ship.
func TestDebPkgManagerListStatusAndStatusD(t *testing.T) {
	// Synthetic: the shape a Debian 13 image showed, with Debian's own libc6
	// values. The status file and status.d/libc6 hold the same entry; status.d
	// drops the Status line. (Fields cut down to the ones the parser reads.)
	const libc6Status = `Package: libc6
Status: install ok installed
Source: glibc
Version: 2.41-12+deb13u2
Architecture: amd64
Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>
Description: GNU C Library: Shared libraries
`
	const libc6StatusD = `Package: libc6
Source: glibc
Version: 2.41-12+deb13u2
Architecture: amd64
Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>
Description: GNU C Library: Shared libraries
`
	// Synthetic: what apt leaves on an image after an upgrade and a
	// removal; dpkg updates the status file and leaves status.d alone. No
	// target showed these.
	const status = libc6Status + `
Package: zlib1g
Status: install ok installed
Version: 1:1.3.dfsg+really1.3.1-2
Architecture: amd64

Package: bash
Status: deinstall ok config-files
Version: 5.2.37-2+b5
Architecture: amd64
`
	fs := afero.NewMemMapFs()
	write := func(path, content string) {
		require.NoError(t, afero.WriteFile(fs, path, []byte(content), 0o644))
	}
	write("/var/lib/dpkg/status", status)
	write("/var/lib/dpkg/status.d/libc6", libc6StatusD)
	write("/var/lib/dpkg/status.d/zlib1g", "Package: zlib1g\nVersion: 1:1.3.dfsg+really1.3.1-1\nArchitecture: amd64\n")
	write("/var/lib/dpkg/status.d/bash", "Package: bash\nVersion: 5.2.37-2+b5\nArchitecture: amd64\n")
	// Synthetic: entries the status file does not have stay, as on distroless
	// images that have no status file at all; and a second architecture of a
	// package is a package of its own.
	write("/var/lib/dpkg/status.d/tzdata", "Package: tzdata\nVersion: 2026a-1\nArchitecture: all\n")
	write("/var/lib/dpkg/status.d/libc6-i386", "Package: libc6\nVersion: 2.41-12+deb13u2\nArchitecture: i386\n")

	pm := &DebPkgManager{
		conn:     &dpkgImageConn{fs: fs},
		platform: &inventory.Platform{Name: "debian", Version: "13"},
	}
	pkgs, err := pm.List()
	require.NoError(t, err)

	got := []string{}
	for _, p := range pkgs {
		got = append(got, p.Name+":"+p.Arch+"="+p.Version)
	}
	assert.ElementsMatch(t, []string{
		"libc6:amd64=2.41-12+deb13u2",
		"zlib1g:amd64=1:1.3.dfsg+really1.3.1-2",
		"tzdata:all=2026a-1",
		"libc6:i386=2.41-12+deb13u2",
	}, got)
}

func TestParseDpkgPackagesMarksPythonCandidates(t *testing.T) {
	status := `Package: ufw
Status: install ok installed
Version: 0.36.2-6
Architecture: all
Depends: iptables, ucf, python3:any, debconf (>= 0.5) | debconf-2.0

Package: zlib1g
Status: install ok installed
Version: 1:1.3.dfsg-3.1ubuntu2
Architecture: amd64
Depends: libc6 (>= 2.14)

Package: python3-six
Status: install ok installed
Version: 1.16.0-4
Architecture: all

Package: tool
Status: install ok installed
Version: 1
Architecture: all
Pre-Depends: python3-minimal (= 3.12.3-0ubuntu2.1)
`
	pkgs, err := ParseDpkgPackages(&inventory.Platform{Name: "ubuntu"}, strings.NewReader(status))
	require.NoError(t, err)
	got := map[string]bool{}
	for _, p := range pkgs {
		got[p.Name] = p.pythonCandidate
	}
	assert.Equal(t, map[string]bool{"ufw": true, "zlib1g": false, "python3-six": true, "tool": true}, got)
}

// Measured: the file lists and grep output of debian:12 with python3-requests
// and ufw installed, 2026-12-06 (dpkg-python-lists-debian12.txt).
func TestDebPythonMetadataOwners_ListGrep(t *testing.T) {
	lists := "1765000000.0 python3-requests.list\n1765000000.0 ufw.list\n1765000000.0 libc6:amd64.list\n"
	grepOut := readFixture(t, "dpkg-python-lists-debian12.txt")
	installed := []Package{
		{Name: "python3-requests", Arch: "all", Status: "install ok installed"},
		{Name: "ufw", Arch: "all", Status: "install ok installed"},
		{Name: "libc6", Arch: "amd64", Status: "install ok installed"},
		// Synthetic: removed, its configuration kept. A missing list is
		// expected there.
		{Name: "gone", Arch: "all", Status: "deinstall ok config-files"},
	}
	newConn := func(grep ownerCmd) *ownerConn {
		conn := newOwnerConn(t)
		conn.cmds = map[string]ownerCmd{dpkgListMtimesCmd: {out: lists}, dpkgPythonListsCmd: grep}
		return conn
	}

	conn := newConn(ownerCmd{out: grepOut})
	idx, err := (&DebPkgManager{conn: conn}).PythonMetadataOwners(installed)
	require.NoError(t, err)
	assert.Equal(t, OwnershipComplete, idx.Completeness())
	assert.Equal(t, []string{dpkgListMtimesCmd, dpkgPythonListsCmd}, conn.ran, "dpkg -S never runs")
	owner, state := idx.Lookup("/usr/lib/python3/dist-packages/ufw-0.36.2.egg-info")
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "ufw", owner)

	// Synthetic: an installed package without a list (an image that stripped
	// them) leaves owners unknown, as dpkg -S's warning did.
	conn = newConn(ownerCmd{out: grepOut})
	stripped := append(slices.Clone(installed), Package{Name: "stripped", Status: "install ok installed"})
	idx, err = (&DebPkgManager{conn: conn}).PythonMetadataOwners(stripped)
	require.NoError(t, err)
	assert.Equal(t, OwnershipPartial, idx.Completeness())

	// Synthetic: no list names a metadata file, grep exits 1. Nothing is owned.
	conn = newConn(ownerCmd{exit: 1})
	idx, err = (&DebPkgManager{conn: conn}).PythonMetadataOwners(installed)
	require.NoError(t, err)
	assert.Equal(t, OwnershipComplete, idx.Completeness())
	_, state = idx.Lookup("/usr/lib/python3/dist-packages/requests-2.28.1.egg-info/PKG-INFO")
	assert.Equal(t, OwnerNone, state)
}

// dpkgOnly makes the grep over the file lists fail, so dpkg -S answers.
var dpkgOnly = map[string]ownerCmd{dpkgListMtimesCmd: {out: "1765000000.0 ufw.list\n"}, dpkgPythonListsCmd: {exit: 2}}

func TestDebPythonMetadataOwners_Command(t *testing.T) {
	out := readFixture(t, "dpkg-python-owners-debian12.txt")

	// Measured: dpkg exits 1 when one pattern matches nothing, stdout intact.
	// Synthetic: grep cannot read the lists (exit 2), so dpkg answers.
	conn := newOwnerConn(t)
	conn.out, conn.exit = out, 1
	conn.cmds = dpkgOnly
	idx, err := (&DebPkgManager{conn: conn}).PythonMetadataOwners(nil)
	require.NoError(t, err)
	assert.Equal(t, OwnershipComplete, idx.Completeness())
	assert.Equal(t, []string{dpkgListMtimesCmd, dpkgPythonListsCmd, dpkgPythonOwnersCmd}, conn.ran)
	_, state := idx.Lookup("/usr/lib/python3/dist-packages/requests-2.28.1.egg-info/PKG-INFO")
	assert.Equal(t, OwnerFound, state)

	// Measured: debian:12 without Python, every pattern unmatched: empty
	// stdout, exit 1. Nothing is owned.
	conn = newOwnerConn(t)
	conn.exit = 1
	idx, err = (&DebPkgManager{conn: conn}).PythonMetadataOwners(nil)
	require.NoError(t, err)
	assert.Equal(t, OwnershipComplete, idx.Completeness())
	_, state = idx.Lookup("/usr/lib/python3/dist-packages/a.dist-info/METADATA")
	assert.Equal(t, OwnerNone, state)

	// Synthetic: no dpkg binary (127) falls back to the file lists, which is
	// a partial answer.
	conn = newOwnerConn(t)
	conn.exit = 127
	idx, err = (&DebPkgManager{conn: conn}).PythonMetadataOwners(nil)
	require.NoError(t, err)
	assert.Equal(t, OwnershipPartial, idx.Completeness())
}

func TestDebPythonMetadataOwners_StaticFileLists(t *testing.T) {
	conn := newOwnerConn(t)
	conn.noCommands = true
	list := readFixture(t, "dpkg-info-ufw-ubuntu2404.list")
	// ufw is a candidate through python3:any. The multi-arch file name carries
	// the architecture. The unrelated package has a list too, which must stay
	// unread.
	require.NoError(t, afero.WriteFile(conn.fs, "/var/lib/dpkg/info/ufw.list", []byte(list), 0o644))
	require.NoError(t, afero.WriteFile(conn.fs, "/var/lib/dpkg/info/python3-ma:amd64.list",
		[]byte("/usr/lib/python3/dist-packages/ma-1.dist-info/METADATA\n"), 0o644))
	require.NoError(t, afero.WriteFile(conn.fs, "/var/lib/dpkg/info/unrelated.list",
		[]byte("/usr/lib/python3/dist-packages/hidden-1.dist-info/METADATA\n"), 0o644))

	pkgs := []Package{
		{Name: "ufw", Arch: "all", pythonCandidate: true},
		{Name: "python3-ma", Arch: "amd64", pythonCandidate: true},
		{Name: "unrelated", Arch: "all"},
		{Name: "python3-nolist", Arch: "all", pythonCandidate: true},
	}
	idx, err := (&DebPkgManager{conn: conn}).PythonMetadataOwners(pkgs)
	require.NoError(t, err)
	assert.Empty(t, conn.ran, "a static connection runs no command")
	assert.Equal(t, OwnershipPartial, idx.Completeness())

	owner, state := idx.Lookup("/usr/lib/python3/dist-packages/ufw-0.36.2.egg-info/PKG-INFO")
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "ufw", owner)
	owner, state = idx.Lookup("/usr/lib/python3/dist-packages/ma-1.dist-info/METADATA")
	assert.Equal(t, OwnerFound, state)
	assert.Equal(t, "python3-ma", owner, "owner is the package name without the architecture")
	_, state = idx.Lookup("/usr/lib/python3/dist-packages/hidden-1.dist-info/METADATA")
	assert.Equal(t, OwnerUndetermined, state, "the list of a non-candidate is not read, and a partial index cannot say not owned")
}

// Measured: debian:12 with python3-requests installed and its
// /var/lib/dpkg/info/python3-requests.list deleted, as images that strip file
// lists do. dpkg -S exits 0, stdout lacks python3-requests, and stderr says
// "files list file for package ... missing; assuming package has no files".
func TestDebPythonMetadataOwners_StrippedFileLists(t *testing.T) {
	conn := newOwnerConn(t)
	conn.cmds = dpkgOnly
	conn.out = readFixture(t, "dpkg-python-owners-debian12-stripped-lists.txt")
	conn.stderr = readFixture(t, "dpkg-python-owners-debian12-stripped-lists.stderr.txt")
	idx, err := (&DebPkgManager{conn: conn}).PythonMetadataOwners(nil)
	require.NoError(t, err)
	assert.Equal(t, OwnershipPartial, idx.Completeness())

	owner, state := idx.Lookup("/usr/lib/python3/dist-packages/six-1.16.0.egg-info/PKG-INFO")
	assert.Equal(t, OwnerFound, state, "owners dpkg did find stay found")
	assert.Equal(t, "python3-six", owner)
	_, state = idx.Lookup("/usr/lib/python3/dist-packages/requests-2.28.1.egg-info/PKG-INFO")
	assert.Equal(t, OwnerUndetermined, state, "the package whose list is gone is unknown, never not owned")

	// Measured: only the no-match notices on stderr leave the index complete.
	conn = newOwnerConn(t)
	conn.cmds = dpkgOnly
	conn.out = readFixture(t, "dpkg-python-owners-debian12.txt")
	conn.stderr = "dpkg-query: no path found matching pattern *.dist-info/METADATA\n"
	idx, err = (&DebPkgManager{conn: conn}).PythonMetadataOwners(nil)
	require.NoError(t, err)
	assert.Equal(t, OwnershipComplete, idx.Completeness())
}

// countCmd says how often command was run.
func countCmd(ran []string, command string) int {
	n := 0
	for _, c := range ran {
		if c == command {
			n++
		}
	}
	return n
}

// Measured: on Ubuntu 26.10 with an empty /var/lib/apt/lists, osProvided read
// null when queried before available and true after it, because only the
// update check ran `apt-get update`.
func TestDpkgIndexRefreshPrecedesSources(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	pf := &inventory.Platform{Name: "ubuntu"}

	t.Run("sources first", func(t *testing.T) {
		conn := &apkCmdConn{Connection: base}
		dpm := &DebPkgManager{conn: conn, platform: pf}
		_, err := dpm.Sources(nil)
		require.NoError(t, err)
		require.NotEmpty(t, conn.ran)
		assert.Equal(t, aptUpdateCmd, conn.ran[0], "sources refresh the indexes before reading them")
		_, _ = dpm.Available()
		assert.Equal(t, 1, countCmd(conn.ran, aptUpdateCmd), "the indexes are refreshed once per scan")
	})

	t.Run("updates first", func(t *testing.T) {
		conn := &apkCmdConn{Connection: base}
		dpm := &DebPkgManager{conn: conn, platform: pf}
		_, _ = dpm.Available()
		require.NotEmpty(t, conn.ran)
		assert.Equal(t, aptUpdateCmd, conn.ran[0])
		_, err := dpm.Sources(nil)
		require.NoError(t, err)
		assert.Equal(t, 1, countCmd(conn.ran, aptUpdateCmd), "the indexes are refreshed once per scan")
	})

	t.Run("no commands", func(t *testing.T) {
		// Synthetic: an image or snapshot scan reads the indexes as they are.
		conn := &apkCmdConn{Connection: base, noCommands: true}
		dpm := &DebPkgManager{conn: conn, platform: pf}
		_, err := dpm.Sources(nil)
		require.NoError(t, err)
		assert.Zero(t, countCmd(conn.ran, aptUpdateCmd))
	})
}

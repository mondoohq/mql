// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// apk-tools 3, which BellSoft Alpaquita and BellSoft Hardened Containers ship,
// keeps the database under /var/lib/apk. List() only looked under /lib/apk and
// /usr/lib/apk, so it reported "could not read apk package list" on a system
// whose database was sitting there in full.
func TestAlpinePkgManagerListVarLibDatabase(t *testing.T) {
	pf := &inventory.Platform{
		Name:    "bellsoft-hardened-containers",
		Version: "stream",
		Arch:    "x86_64",
		Family:  []string{"linux", "unix", "os"},
	}

	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/packages_apk_var_lib.toml"))
	require.NoError(t, err)

	apm := &AlpinePkgManager{conn: conn, platform: pf}
	pkgs, err := apm.List()
	require.NoError(t, err)
	require.Len(t, pkgs, 2)

	assert.Equal(t, "busybox", pkgs[0].Name)
	assert.Equal(t, "1.38.0-r2", pkgs[0].Version)
	assert.Equal(t, "x86_64", pkgs[0].Arch)
	assert.Equal(t, AlpinePkgFormat, pkgs[0].Format)
	assert.Equal(t, "busybox-binsh", pkgs[1].Name)
	assert.Equal(t, "busybox", pkgs[1].Origin)
}

func TestAlpineApkdbParser(t *testing.T) {
	pf := &inventory.Platform{
		Name:    "alpine",
		Version: "3.7.0",
		Arch:    "x86_64",
		Family:  []string{"linux", "unix", "os"},
		Labels: map[string]string{
			"distro-id": "alpine",
		},
	}

	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/packages_apk.toml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := mock.FileSystem().Open("/lib/apk/db/installed")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	m := ParseApkDbPackages(pf, f)
	assert.Equal(t, 7, len(m), "detected the right amount of packages")

	p := Package{
		Name:        "musl",
		Version:     "1.1.18-r2",
		Arch:        "x86_64",
		Description: "the musl c library (libc) implementation",
		License:     "MIT",
		Origin:      "musl",
		PUrl:        "pkg:apk/alpine/musl@1.1.18-r2?arch=x86_64&distro=alpine-3.7.0",
		CPEs: []string{
			"cpe:2.3:a:*:musl:1.1.18-r2:*:*:*:*:*:x86_64:*",
		},
		Format:         AlpinePkgFormat,
		FilesAvailable: PkgFilesIncluded,
		Files: []FileRecord{
			{
				Path: "/lib/apk/db/installed",
			},
		},
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	p = Package{
		Name:        "libressl2.6-libcrypto",
		License:     "custom",
		Version:     "2.6.3-r0",
		Arch:        "x86_64",
		Description: "libressl libcrypto library",
		Origin:      "libressl",
		PUrl:        "pkg:apk/alpine/libressl2.6-libcrypto@2.6.3-r0?arch=x86_64&distro=alpine-3.7.0",
		CPEs: []string{
			"cpe:2.3:a:*:libressl2.6-libcrypto:2.6.3-r0:*:*:*:*:*:x86_64:*",
		},
		Format:         AlpinePkgFormat,
		FilesAvailable: PkgFilesIncluded,
		Files: []FileRecord{
			{
				Path: "/lib/apk/db/installed",
			},
		},
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	p = Package{
		Name:        "libressl2.6-libssl",
		License:     "custom",
		Version:     "2.6.3-r0",
		Arch:        "x86_64",
		Description: "libressl libssl library",
		Origin:      "libressl",
		PUrl:        "pkg:apk/alpine/libressl2.6-libssl@2.6.3-r0?arch=x86_64&distro=alpine-3.7.0",
		CPEs: []string{
			"cpe:2.3:a:*:libressl2.6-libssl:2.6.3-r0:*:*:*:*:*:x86_64:*",
		},
		Format:         AlpinePkgFormat,
		FilesAvailable: PkgFilesIncluded,
		Files: []FileRecord{
			{
				Path: "/lib/apk/db/installed",
			},
		},
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	p = Package{
		Name:        "apk-tools",
		License:     "GPL2",
		Version:     "2.8.2-r0",
		Arch:        "x86_64",
		Description: "Alpine Package Keeper - package manager for alpine",
		Origin:      "apk-tools",
		PUrl:        "pkg:apk/alpine/apk-tools@2.8.2-r0?arch=x86_64&distro=alpine-3.7.0",
		CPEs: []string{
			"cpe:2.3:a:*:apk-tools:2.8.2-r0:*:*:*:*:*:x86_64:*",
		},
		Format:         AlpinePkgFormat,
		FilesAvailable: PkgFilesIncluded,
		Files: []FileRecord{
			{
				Path: "/lib/apk/db/installed",
			},
		},
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	p = Package{
		Name:        "busybox",
		License:     "GPL2",
		Version:     "1.27.2-r7",
		Arch:        "x86_64",
		Description: "Size optimized toolbox of many common UNIX utilities",
		Origin:      "busybox",
		PUrl:        "pkg:apk/alpine/busybox@1.27.2-r7?arch=x86_64&distro=alpine-3.7.0",
		CPEs: []string{
			"cpe:2.3:a:*:busybox:1.27.2-r7:*:*:*:*:*:x86_64:*",
		},
		Format:         AlpinePkgFormat,
		FilesAvailable: PkgFilesIncluded,
		Files: []FileRecord{
			{
				Path: "/lib/apk/db/installed",
			},
		},
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)

	p = Package{
		Name:        "alpine-baselayout",
		License:     "GPL2",
		Version:     "3.0.5-r2",
		Arch:        "x86_64",
		Description: "Alpine base dir structure and init scripts",
		Origin:      "alpine-baselayout",
		PUrl:        "pkg:apk/alpine/alpine-baselayout@3.0.5-r2?arch=x86_64&distro=alpine-3.7.0",
		CPEs: []string{
			"cpe:2.3:a:*:alpine-baselayout:3.0.5-r2:*:*:*:*:*:x86_64:*",
		},
		Format:         AlpinePkgFormat,
		FilesAvailable: PkgFilesIncluded,
		Files: []FileRecord{
			{Path: "/lib/apk/db/installed"},
		},
	}
	assert.Equal(t, p, findPkg(m, p.Name), p.Name)
}

// TestApkBuildTimestampIsNotAnEpoch pins the lowercase `t:` field of the apk
// database as the package build timestamp rather than an epoch. apk has no
// epoch concept, so `t:` must never reach the version, the epoch or the package
// URL. The records below are taken from an Alpine 3.23.5 host, where every one
// of the 235 installed packages reported a timestamp-prefixed version.
func TestApkBuildTimestampIsNotAnEpoch(t *testing.T) {
	pf := &inventory.Platform{
		Name:    "alpine",
		Version: "3.23.5",
		Arch:    "x86_64",
		Family:  []string{"linux", "unix", "os"},
		Labels: map[string]string{
			"distro-id": "alpine",
		},
	}

	tests := []struct {
		name      string
		version   string
		timestamp string
	}{
		{"busybox", "1.37.0-r30", "1765894768"},
		{"musl", "1.2.5-r23", "1775835052"},
		{"apk-tools", "3.0.6-r0", "1776175586"},
		{"nginx", "1.28.3-r7", "1784813488"},
	}

	var db bytes.Buffer
	for _, test := range tests {
		db.WriteString("P:" + test.name + "\n")
		db.WriteString("V:" + test.version + "\n")
		db.WriteString("A:x86_64\n")
		db.WriteString("o:" + test.name + "\n")
		db.WriteString("t:" + test.timestamp + "\n")
		db.WriteString("\n")
	}

	pkgs := ParseApkDbPackages(pf, bytes.NewReader(db.Bytes()))
	require.Len(t, pkgs, len(tests))

	for i, test := range tests {
		pkg := pkgs[i]
		require.Equal(t, test.name, pkg.Name)

		// the version is the `V:` field verbatim, with no timestamp prefix
		assert.Equal(t, test.version, pkg.Version, "version of %s", test.name)

		// apk has no epoch, so nothing may be reported as one
		assert.Empty(t, pkg.Epoch, "epoch of %s", test.name)

		// and neither the timestamp nor an epoch qualifier reaches the purl
		assert.Equal(t,
			"pkg:apk/alpine/"+test.name+"@"+test.version+"?arch=x86_64&distro=alpine-3.23.5",
			pkg.PUrl, "purl of %s", test.name)
		assert.NotContains(t, pkg.PUrl, test.timestamp, "purl of %s carries the build timestamp", test.name)
		assert.NotContains(t, pkg.PUrl, "epoch=", "purl of %s carries an epoch qualifier", test.name)

		// the cpe is built from the same version
		assert.Equal(t,
			[]string{"cpe:2.3:a:*:" + test.name + ":" + test.version + ":*:*:*:*:*:x86_64:*"},
			pkg.CPEs, "cpes of %s", test.name)
	}
}

func TestApkUpdateParser(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/updates_apk.toml"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := mock.RunCommand("apk version -v -l '<'")
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, err)

	m, err := ParseApkUpdates(c.Stdout)
	assert.Nil(t, err)
	assert.Equal(t, 2, len(m), "detected the right amount of package updates")

	update := m["busybox"]
	assert.Equal(t, "busybox", update.Name, "pkg name detected")
	assert.Equal(t, "1.28.4-r0", update.Version, "pkg version detected")
	assert.Equal(t, "1.28.4-r1", update.Available, "pkg available version detected")

	update = m["ssl_client"]
	assert.Equal(t, "ssl_client", update.Name, "pkg name detected")
	assert.Equal(t, "1.28.4-r0", update.Version, "pkg version detected")
	assert.Equal(t, "1.28.4-r1", update.Available, "pkg available version detected")
}

// apk package names contain '-' and '+' (busybox-binsh, linux-virt, xz-libs,
// libstdc++). The parser split the first column at the first '-', so
// busybox-binsh's update landed on busybox, libstdc++ never matched, and
// xz-libs read as an update of xz.
func TestApkUpdateParserHyphenatedNames(t *testing.T) {
	// Measured: Alpine 3.20, apk-tools 2.14.4, `apk version -v -l '<'`, 2026-12-05.
	// The trailing space after the available version is in apk's output.
	const alpine320 = `Installed:                                Available:
alpine-base-3.20.9-r0                   < 3.20.10-r0
alpine-release-3.20.9-r0                < 3.20.10-r0
apk-tools-2.14.4-r1                     < 2.14.13-r0
ca-certificates-bundle-20250911-r0      < 20261020-r0
gnutls-3.8.5-r0                         < 3.8.13-r0
libcap2-2.70-r0                         < 2.78-r0
libcrypto3-3.3.6-r0                     < 3.3.7-r0
libexpat-2.7.3-r0                       < 2.8.1-r0
libssl3-3.3.6-r0                        < 3.3.7-r0
linux-virt-6.6.121-r0                   < 6.6.142-r0
musl-1.2.5-r1                           < 1.2.5-r4
musl-utils-1.2.5-r1                     < 1.2.5-r4
nettle-3.9.1-r0                         < 3.10.2-r0
openssh-9.7_p1-r5                       < 9.7_p1-r6
openssh-client-common-9.7_p1-r5         < 9.7_p1-r6
openssh-client-default-9.7_p1-r5        < 9.7_p1-r6
openssh-keygen-9.7_p1-r5                < 9.7_p1-r6
openssh-server-9.7_p1-r5                < 9.7_p1-r6
openssh-server-common-9.7_p1-r5         < 9.7_p1-r6
openssh-server-common-openrc-9.7_p1-r5  < 9.7_p1-r6
openssh-server-pam-9.7_p1-r5            < 9.7_p1-r6
openssh-sftp-server-9.7_p1-r5           < 9.7_p1-r6
py3-requests-2.32.4-r0                  < 2.33.1-r0
py3-requests-pyc-2.32.4-r0              < 2.33.1-r0
pyc-3.12.12-r0                          < 3.12.13-r0
python3-3.12.12-r0                      < 3.12.13-r0
python3-pyc-3.12.12-r0                  < 3.12.13-r0
python3-pycache-pyc0-3.12.12-r0         < 3.12.13-r0
sqlite-libs-3.45.3-r2                   < 3.45.3-r3
tzdata-2025c-r0                         < 2026b-r0
xz-libs-5.6.2-r1                        < 5.8.3-r0
zlib-1.3.1-r1                           < 1.3.2-r0
`

	// Measured: Alpine 3.23, apk-tools 3.0.9, `apk version -v -l '<'`, 2026-12-05.
	const alpine323 = `Installed:                                Available:
apk-tools-3.0.9-r0                      < 3.0.11-r0
busybox-1.37.0-r30                      < 1.37.0-r31
busybox-binsh-1.37.0-r30                < 1.37.0-r31
busybox-mdev-openrc-1.37.0-r30          < 1.37.0-r31
busybox-openrc-1.37.0-r30               < 1.37.0-r31
busybox-suid-1.37.0-r30                 < 1.37.0-r31
gnutls-3.8.13-r0                        < 3.8.14-r0
libapk-3.0.9-r0                         < 3.0.11-r0
libcrypto3-3.5.9-r0                     < 3.5.10-r0
libexpat-2.10.0-r0                      < 2.11.0-r0
libffi-3.5.2-r0                         < 3.8.2-r0
libssl3-3.5.9-r0                        < 3.5.10-r0
linux-virt-6.18.60-r0                   < 6.18.66-r0
ssl_client-1.37.0-r30                   < 1.37.0-r31
xz-libs-5.8.4-r0                        < 5.8.5-r0
zlib-1.3.2-r1                           < 1.4-r0
zstd-libs-1.5.7-r2                      < 1.6.0-r1
`

	// Measured: Alpine 3.25, apk-tools 3.0.11, `apk version -v -l '<'`, 2026-12-05.
	// The only pending update; the host was reported up to date.
	const alpine325 = `Installed:                                Available:
xz-libs-5.8.4-r0                        < 5.8.5-r0
`

	t.Run("alpine 3.20, apk-tools 2", func(t *testing.T) {
		m, err := ParseApkUpdates(strings.NewReader(alpine320))
		require.NoError(t, err)
		// 32 lines below the header, one update each
		assert.Len(t, m, 32)
		for name, want := range map[string]PackageUpdate{
			"alpine-base":                  {Version: "3.20.9-r0", Available: "3.20.10-r0"},
			"apk-tools":                    {Version: "2.14.4-r1", Available: "2.14.13-r0"},
			"ca-certificates-bundle":       {Version: "20250911-r0", Available: "20261020-r0"},
			"linux-virt":                   {Version: "6.6.121-r0", Available: "6.6.142-r0"},
			"openssh":                      {Version: "9.7_p1-r5", Available: "9.7_p1-r6"},
			"openssh-server-common-openrc": {Version: "9.7_p1-r5", Available: "9.7_p1-r6"},
			"py3-requests":                 {Version: "2.32.4-r0", Available: "2.33.1-r0"},
			"py3-requests-pyc":             {Version: "2.32.4-r0", Available: "2.33.1-r0"},
			"python3-pycache-pyc0":         {Version: "3.12.12-r0", Available: "3.12.13-r0"},
			"xz-libs":                      {Version: "5.6.2-r1", Available: "5.8.3-r0"},
		} {
			want.Name = name
			assert.Equal(t, want, m[name], name)
		}
		// first-dash prefixes of the names above are not packages with updates
		for _, name := range []string{"alpine", "apk", "ca", "linux", "py3", "xz"} {
			assert.NotContains(t, m, name)
		}
	})

	t.Run("alpine 3.23, apk-tools 3", func(t *testing.T) {
		m, err := ParseApkUpdates(strings.NewReader(alpine323))
		require.NoError(t, err)
		assert.Len(t, m, 17)
		// busybox keeps its own update instead of the last busybox-* line's
		assert.Equal(t, PackageUpdate{Name: "busybox", Version: "1.37.0-r30", Available: "1.37.0-r31"}, m["busybox"])
		assert.Equal(t, PackageUpdate{Name: "busybox-binsh", Version: "1.37.0-r30", Available: "1.37.0-r31"}, m["busybox-binsh"])
		assert.Equal(t, PackageUpdate{Name: "busybox-mdev-openrc", Version: "1.37.0-r30", Available: "1.37.0-r31"}, m["busybox-mdev-openrc"])
		assert.Equal(t, PackageUpdate{Name: "linux-virt", Version: "6.18.60-r0", Available: "6.18.66-r0"}, m["linux-virt"])
		assert.Equal(t, PackageUpdate{Name: "zstd-libs", Version: "1.5.7-r2", Available: "1.6.0-r1"}, m["zstd-libs"])
		assert.Equal(t, PackageUpdate{Name: "ssl_client", Version: "1.37.0-r30", Available: "1.37.0-r31"}, m["ssl_client"])
	})

	t.Run("alpine 3.25, apk-tools 3", func(t *testing.T) {
		m, err := ParseApkUpdates(strings.NewReader(alpine325))
		require.NoError(t, err)
		// xz-libs is not an update of xz, an installed xz must not read as outdated
		assert.Equal(t, map[string]PackageUpdate{
			"xz-libs": {Name: "xz-libs", Version: "5.8.4-r0", Available: "5.8.5-r0"},
		}, m)
	})

	t.Run("plus in the name", func(t *testing.T) {
		// Synthetic: libstdc++ is installed on every measured host but had no
		// pending update; the line follows the measured format.
		m, err := ParseApkUpdates(strings.NewReader("Installed:                                Available:\n" +
			"libstdc++-14.2.0-r4                     < 14.2.0-r6 \n"))
		require.NoError(t, err)
		assert.Equal(t, map[string]PackageUpdate{
			"libstdc++": {Name: "libstdc++", Version: "14.2.0-r4", Available: "14.2.0-r6"},
		}, m)
	})

	t.Run("lines that are not an update", func(t *testing.T) {
		// Synthetic: header only, a token with no version, and a line with
		// another comparison operator.
		m, err := ParseApkUpdates(strings.NewReader("Installed:                                Available:\n" +
			"busybox                                 < 1.37.0-r31 \n" +
			"busybox-1.37.0-r31                      = 1.37.0-r31 \n" +
			"\n"))
		require.NoError(t, err)
		assert.Empty(t, m)
	})
}

func TestApkField(t *testing.T) {
	// The parser used the regexp `^([A-Za-z]):(.*)$` before.
	tests := []struct {
		line  string
		key   byte
		value string
		ok    bool
	}{
		{"P:musl", 'P', "musl", true},
		{"V:1.2.5-r0", 'V', "1.2.5-r0", true},
		{"t:1234567890", 't', "1234567890", true},
		{"L:MIT", 'L', "MIT", true},
		// an empty value still matches, because the regexp used `.*`
		{"T:", 'T', "", true},
		// file lines are fields too, the parser just keeps none of them
		{"R:libc.musl-x86_64.so.1", 'R', "libc.musl-x86_64.so.1", true},
		// the key must be exactly one ASCII letter followed by a colon
		{"PP:musl", 0, "", false},
		{"1:musl", 0, "", false},
		{":musl", 0, "", false},
		{"P", 0, "", false},
		{"", 0, "", false},
		{" P:musl", 0, "", false},
	}
	for _, test := range tests {
		key, value, ok := apkField([]byte(test.line))
		assert.Equal(t, test.ok, ok, "match for %q", test.line)
		assert.Equal(t, test.key, key, "key for %q", test.line)
		assert.Equal(t, test.value, string(value), "value for %q", test.line)
	}
}

// apkBenchDB builds a database in the shape of /lib/apk/db/installed. Most
// lines of a real database list directories and files.
func apkBenchDB(pkgCount int, filesPerPkg int) []byte {
	var buf bytes.Buffer
	for i := range pkgCount {
		name := "package-" + strconv.Itoa(i)
		buf.WriteString("C:Q1eVpkasdfjkl" + strconv.Itoa(i) + "=\n")
		buf.WriteString("P:" + name + "\n")
		buf.WriteString("V:1." + strconv.Itoa(i) + ".0-r0\n")
		buf.WriteString("A:x86_64\n")
		buf.WriteString("S:" + strconv.Itoa(10000+i) + "\n")
		buf.WriteString("I:" + strconv.Itoa(40000+i) + "\n")
		buf.WriteString("T:short description for " + name + "\n")
		buf.WriteString("U:https://example.org/" + name + "\n")
		buf.WriteString("L:MIT\n")
		buf.WriteString("o:" + name + "\n")
		buf.WriteString("m:Alpine Developers <foo@example.org>\n")
		buf.WriteString("t:176000000" + strconv.Itoa(i%10) + "\n")
		buf.WriteString("c:abcdef0123456789abcdef0123456789abcdef01\n")
		buf.WriteString("D:so:libc.musl-x86_64.so.1 so:libz.so.1\n")
		buf.WriteString("p:cmd:" + name + "=1.0.0-r0\n")
		buf.WriteString("F:usr/lib/" + name + "\n")
		for j := range filesPerPkg {
			buf.WriteString("R:file-" + strconv.Itoa(j) + ".so\n")
			buf.WriteString("Z:Q1abcdefghijklmnop" + strconv.Itoa(j) + "=\n")
		}
		buf.WriteString("\n")
	}
	return buf.Bytes()
}

func TestApkLongLineDoesNotTruncate(t *testing.T) {
	pf := &inventory.Platform{Name: "alpine", Version: "3.21", Arch: "x86_64"}

	// a dependency line well past the 64KB default of bufio.Scanner
	var buf bytes.Buffer
	buf.WriteString("P:first\nV:1.0.0-r0\nA:x86_64\n\n")
	buf.WriteString("P:huge\nV:2.0.0-r0\nA:x86_64\n")
	buf.WriteString("D:" + strings.Repeat("so:libfoo.so.1 ", 6000) + "\n\n")
	buf.WriteString("P:last\nV:3.0.0-r0\nA:x86_64\n\n")

	pkgs := ParseApkDbPackages(pf, bytes.NewReader(buf.Bytes()))

	names := make([]string, len(pkgs))
	for i := range pkgs {
		names[i] = pkgs[i].Name
	}
	// without a raised scanner limit the scan stops at the long line and the
	// packages behind it are lost
	assert.Equal(t, []string{"first", "huge", "last"}, names)
}

func TestApkLastPackage(t *testing.T) {
	pf := &inventory.Platform{Name: "alpine", Version: "3.21", Arch: "x86_64"}
	db := "P:first\nV:1.0.0-r0\nA:x86_64\n\nP:last\nV:2.0.0-r0\nA:x86_64\n"

	// a database whose last package has no trailing empty line
	pkgs := ParseApkDbPackages(pf, bytes.NewReader([]byte(db)))
	assert.Len(t, pkgs, 2)
	assert.Equal(t, "last", pkgs[1].Name)

	// and one that ends the last package with an empty line
	pkgs = ParseApkDbPackages(pf, bytes.NewReader([]byte(db+"\n")))
	assert.Len(t, pkgs, 2)
	assert.Equal(t, "last", pkgs[1].Name)
}

func BenchmarkParseApkDbPackages(b *testing.B) {
	data := apkBenchDB(60, 60)
	pf := &inventory.Platform{Name: "alpine", Version: "3.21", Arch: "x86_64"}

	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkgs := ParseApkDbPackages(pf, bytes.NewReader(data))
		if len(pkgs) != 60 {
			b.Fatalf("expected 60 packages, got %d", len(pkgs))
		}
	}
}

// From alpine:3.23 (apk-tools 3.0.8) and alpine:3.20 (apk-tools 2.14.4)
// containers. With no cached index and no network, apk prints a warning per
// repository, lists nothing and exits 0, which read as "every package is up to
// date".
func TestApkUpdateCheck(t *testing.T) {
	const header = "Installed:                                Available:\n"
	const pending = header +
		"libcrypto3-3.5.8-r0                     < 3.5.9-r0 \n" +
		"libssl3-3.5.8-r0                        < 3.5.9-r0 \n"

	t.Run("updates listed", func(t *testing.T) {
		updates, err := apkUpdateCheck(strings.NewReader(pending), strings.NewReader(""), 0)
		require.NoError(t, err)
		require.Len(t, updates, 2)
		assert.Equal(t, "3.5.9-r0", updates["libcrypto3"].Available)
	})

	t.Run("nothing pending", func(t *testing.T) {
		updates, err := apkUpdateCheck(strings.NewReader(header), strings.NewReader(""), 0)
		require.NoError(t, err)
		assert.Empty(t, updates)
	})

	unreadable := map[string]string{
		"apk-tools 3, offline": "WARNING: fetching https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/APKINDEX.tar.gz: DNS: transient error (try again later)\n" +
			"WARNING: fetching https://dl-cdn.alpinelinux.org/alpine/v3.23/community/aarch64/APKINDEX.tar.gz: DNS: transient error (try again later)\n",
		"apk-tools 2, no cache": "WARNING: opening from cache https://dl-cdn.alpinelinux.org/alpine/v3.20/main: No such file or directory\n" +
			"WARNING: opening from cache https://dl-cdn.alpinelinux.org/alpine/v3.20/community: No such file or directory\n",
	}
	for name, stderr := range unreadable {
		t.Run(name, func(t *testing.T) {
			_, err := apkUpdateCheck(strings.NewReader(header), strings.NewReader(stderr), 0)
			require.ErrorIs(t, err, ErrUpdateCheckFailed)
			assert.Contains(t, err.Error(), "/main")
		})
	}

	t.Run("updates of the repositories it read are kept", func(t *testing.T) {
		stderr := "WARNING: fetching https://dl-cdn.alpinelinux.org/alpine/v3.23/community/aarch64/APKINDEX.tar.gz: DNS: transient error (try again later)\n"
		updates, err := apkUpdateCheck(strings.NewReader(pending), strings.NewReader(stderr), 0)
		require.ErrorIs(t, err, ErrUpdateCheckFailed)
		assert.Equal(t, "3.5.9-r0", updates["libssl3"].Available)
	})

	t.Run("non-zero exit is a failed check", func(t *testing.T) {
		_, err := apkUpdateCheck(strings.NewReader(""), strings.NewReader("ERROR: Failed to open apk database: Permission denied\n"), 99)
		require.ErrorIs(t, err, ErrUpdateCheckFailed)
	})

	t.Run("no apk binary is no update check", func(t *testing.T) {
		_, err := apkUpdateCheck(strings.NewReader(""), strings.NewReader("sh: apk: not found\n"), 127)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrUpdateCheckFailed)
	})
}

// /etc/apk/world from an alpine:3.23 container after
// `apk add busybox=1.37.0-r30 "musl-utils<2" "zlib~1.3"`. package.pinned read
// false for all three: the world constraints were never read.
func TestParseApkWorldPins(t *testing.T) {
	world := "alpine-baselayout\nalpine-keys\nalpine-release\napk-tools\nbusybox=1.37.0-r30\nmusl-utils<2\nzlib~1.3\n" +
		"openssl>3\nfoo@edge\n!bar\n"
	pins := parseApkWorldPins(strings.NewReader(world))
	assert.True(t, pins["busybox"])
	assert.True(t, pins["musl-utils"])
	assert.True(t, pins["zlib"])
	assert.False(t, pins["apk-tools"], "an unversioned entry is not a pin")
	assert.False(t, pins["openssl"], "a lower bound lets the package upgrade")
	assert.False(t, pins["foo"], "a repository tag is not a version hold")
	assert.False(t, pins["bar"])
}

func TestAlpinePkgManagerListReadsWorldPins(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Files: map[string]*mock.MockFileData{
		ApkDbInstalled:   {Content: "P:busybox\nV:1.37.0-r30\nA:aarch64\n\nP:zlib\nV:1.3.2-r0\nA:aarch64\n\nP:musl\nV:1.2.5-r23\nA:aarch64\n\n"},
		"/etc/apk/world": {Content: "busybox=1.37.0-r30\nzlib~1.3\nmusl\n"},
	}}))
	require.NoError(t, err)
	apm := &AlpinePkgManager{conn: conn, platform: &inventory.Platform{Name: "alpine", Version: "3.23.6"}}
	pkgs, err := apm.List()
	require.NoError(t, err)
	pinned := map[string]bool{}
	for _, p := range pkgs {
		pinned[p.Name] = p.Pinned
	}
	assert.Equal(t, map[string]bool{"busybox": true, "zlib": true, "musl": false}, pinned)
}

// An image scan reports the platform in the image config's naming (arm64),
// an in-container scan in uname's (aarch64). The package CPE has to carry the
// architecture apk recorded for the package, as the purl already does, so the
// same image yields the same CPEs on every transport.
func TestApkCpeUsesThePackageArchitecture(t *testing.T) {
	db := "P:musl\nV:1.2.5-r10\nA:aarch64\nL:MIT\no:musl\n\n" +
		"P:alpine-baselayout-data\nV:3.6.8-r1\nA:aarch64\n\n" +
		"P:noarch-pkg\nV:1.0-r0\n\n"
	for _, platformArch := range []string{"arm64", "aarch64"} {
		pf := &inventory.Platform{Name: "alpine", Version: "3.22.1", Arch: platformArch, Family: []string{"linux", "unix", "os"}}
		pkgs := ParseApkDbPackages(pf, strings.NewReader(db))
		require.Len(t, pkgs, 3)
		assert.Equal(t, []string{"cpe:2.3:a:*:musl:1.2.5-r10:*:*:*:*:*:aarch64:*"}, pkgs[0].CPEs, platformArch)
		assert.Contains(t, pkgs[0].PUrl, "arch=aarch64")
		assert.Equal(t, []string{"cpe:2.3:a:*:noarch-pkg:1.0-r0:*:*:*:*:*:" + platformArch + ":*"}, pkgs[2].CPEs,
			"a package with no recorded architecture falls back to the platform's")
	}
}

// apkCmdConn records the commands run on it. The update check and source
// resolution both read the indexes `apk update` writes, so the refresh has to
// come before whichever of them runs first, and only once.
type apkCmdConn struct {
	shared.Connection
	noCommands bool
	ran        []string
}

func (c *apkCmdConn) Capabilities() shared.Capabilities {
	if c.noCommands {
		return shared.Capability_File
	}
	return c.Connection.Capabilities()
}

func (c *apkCmdConn) RunCommand(command string) (*shared.Command, error) {
	c.ran = append(c.ran, command)
	return &shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}, nil
}

// Measured: on Alpine 3.25 with an empty /var/cache/apk, osProvided read null
// when queried before available and true after it, because only the update
// check ran `apk update`.
func TestApkIndexRefreshPrecedesSources(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	pf := &inventory.Platform{Name: "alpine"}

	t.Run("sources first", func(t *testing.T) {
		conn := &apkCmdConn{Connection: base}
		apm := &AlpinePkgManager{conn: conn, platform: pf}
		_, err := apm.Sources(nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"apk update"}, conn.ran, "sources refresh the indexes before reading them")
		_, err = apm.Available()
		require.NoError(t, err)
		assert.Equal(t, []string{"apk update", "apk version -v -l '<'"}, conn.ran)
	})

	t.Run("updates first", func(t *testing.T) {
		conn := &apkCmdConn{Connection: base}
		apm := &AlpinePkgManager{conn: conn, platform: pf}
		_, err := apm.Available()
		require.NoError(t, err)
		_, err = apm.Sources(nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"apk update", "apk version -v -l '<'"}, conn.ran)
	})

	t.Run("no commands", func(t *testing.T) {
		// Synthetic: an image or snapshot scan reads the indexes as they are.
		conn := &apkCmdConn{Connection: base, noCommands: true}
		apm := &AlpinePkgManager{conn: conn, platform: pf}
		_, err := apm.Sources(nil)
		require.NoError(t, err)
		assert.Empty(t, conn.ran)
	})
}

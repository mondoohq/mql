// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: /opt/java/openjdk/release of eclipse-temurin:17, 2026-12-15
// (MODULES shortened).
func TestParseJavaRelease(t *testing.T) {
	rel, err := parseJavaRelease(strings.NewReader(`IMPLEMENTOR="Eclipse Adoptium"
IMPLEMENTOR_VERSION="Temurin-17.0.21.1+2"
JAVA_RUNTIME_VERSION="17.0.21.1+2"
JAVA_VERSION="17.0.21.1"
JAVA_VERSION_DATE="2026-11-17"
LIBC="gnu"
MODULES="java.base java.compiler"
OS_ARCH="aarch64"
OS_NAME="Linux"
SOURCE=".:git:41b754a57540"
IMAGE_TYPE="JDK"
`))
	require.NoError(t, err)
	assert.Equal(t, "Eclipse Adoptium", rel["IMPLEMENTOR"])
	assert.Equal(t, "Temurin-17.0.21.1+2", rel["IMPLEMENTOR_VERSION"])
	assert.Equal(t, "17.0.21.1+2", rel["JAVA_RUNTIME_VERSION"])
	assert.Equal(t, "17.0.21.1", rel["JAVA_VERSION"])
	assert.Equal(t, "java.base java.compiler", rel["MODULES"])
	assert.Equal(t, ".:git:41b754a57540", rel["SOURCE"])
	assert.Len(t, rel, 11)
}

// Synthetic: unquoted and single-quoted values, comments, blank lines, a
// line without "=", an empty value (Debian's SOURCE=""), and a MODULES line
// longer than bufio.Scanner's default 64 KiB buffer; no target showed the
// odd forms.
func TestParseJavaReleaseEdgeCases(t *testing.T) {
	long := strings.Repeat("jdk.module ", 8000)
	rel, err := parseJavaRelease(strings.NewReader("# comment\n\nJAVA_VERSION=1.8.0_392\nIMPLEMENTOR='Azul Systems, Inc.'\nnot a pair\nSOURCE=\"\"\nMODULES=\"" + long + "\"\n"))
	require.NoError(t, err)
	assert.Equal(t, "1.8.0_392", rel["JAVA_VERSION"])
	assert.Equal(t, "Azul Systems, Inc.", rel["IMPLEMENTOR"])
	assert.Equal(t, "", rel["SOURCE"])
	assert.Equal(t, strings.TrimSpace(long), strings.TrimSpace(rel["MODULES"]))
	assert.Len(t, rel, 4)
}

func TestCompareJavaVersions(t *testing.T) {
	// Synthetic: the version forms of JAVA_VERSION across Java 8 to 21.
	assert.Equal(t, 1, compareJavaVersions("21.0.1", "17.0.9"))
	assert.Equal(t, 1, compareJavaVersions("11", "1.8.0_392"))
	assert.Equal(t, -1, compareJavaVersions("1.8.0_392", "1.8.0_401"))
	assert.Equal(t, 1, compareJavaVersions("17.0.10", "17.0.9"))
	assert.Equal(t, 0, compareJavaVersions("17.0.9", "17.0.9"))
	assert.Equal(t, 1, compareJavaVersions("17.0.9.1", "17.0.9"))
}

func writeFiles(t *testing.T, fsys afero.Fs, files map[string]string) {
	t.Helper()
	for p, content := range files {
		require.NoError(t, afero.WriteFile(fsys, p, []byte(content), 0o644))
	}
}

// resolveWith follows the links of a fakeLinks table, as the connection's
// filesystem does.
func resolveWith(links fakeLinks) func(string) string {
	return func(p string) string {
		r, err := resolveSymlinks(links, p)
		if err != nil {
			return p
		}
		return r
	}
}

// Measured: Ubuntu 24.04 with openjdk-8, -11 and -21-jre-headless and
// `update-alternatives --set java` pointing at Java 11, 2026-12-15, from
// `ls -l /usr/bin/java /etc/alternatives/java /usr/lib/jvm`. The default is
// Java 11 even though Java 21 is newer. Fails if the newest runtime or the
// first one listed is taken as the default.
func TestJavaDefaultHomeFollowsAlternatives(t *testing.T) {
	fsys := afero.NewMemMapFs()
	writeFiles(t, fsys, map[string]string{
		"/usr/bin/java": "",
		"/usr/lib/jvm/java-11-openjdk-arm64/bin/java": "",
		"/usr/lib/jvm/java-11-openjdk-arm64/release":  "JAVA_VERSION=\"11.0.33.1\"\n",
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java": "",
		"/usr/lib/jvm/java-21-openjdk-arm64/release":  "JAVA_VERSION=\"21.0.13.1\"\n",
	})
	links := fakeLinks{
		"/usr/bin/java":          "/etc/alternatives/java",
		"/etc/alternatives/java": "/usr/lib/jvm/java-11-openjdk-arm64/bin/java",
	}
	got := javaDefaultHome(&afero.Afero{Fs: fsys}, resolveWith(links), false)
	assert.Equal(t, "/usr/lib/jvm/java-11-openjdk-arm64", got)
}

// Measured: the same Ubuntu 24.04 host with the alternative set to Java 8.
// Ubuntu's Java 8 launcher lives in jre/bin and the JDK directory has no
// release file. Fails if the jre directory is reported as the home.
func TestJavaDefaultHomeJava8JRE(t *testing.T) {
	fsys := afero.NewMemMapFs()
	writeFiles(t, fsys, map[string]string{
		"/usr/bin/java": "",
		"/usr/lib/jvm/java-8-openjdk-arm64/bin/java":     "",
		"/usr/lib/jvm/java-8-openjdk-arm64/jre/bin/java": "",
	})
	links := fakeLinks{
		"/usr/bin/java":          "/etc/alternatives/java",
		"/etc/alternatives/java": "/usr/lib/jvm/java-8-openjdk-arm64/jre/bin/java",
	}
	got := javaDefaultHome(&afero.Afero{Fs: fsys}, resolveWith(links), false)
	assert.Equal(t, "/usr/lib/jvm/java-8-openjdk-arm64", got)
}

// Measured: eclipse-temurin:21, 2026-12-15. No java under the default PATH;
// the image sets PATH=/opt/java/openjdk/bin:... instead.
func TestJavaDefaultHomeTemurinImage(t *testing.T) {
	fsys := afero.NewMemMapFs()
	writeFiles(t, fsys, map[string]string{
		"/opt/java/openjdk/bin/java": "",
		"/opt/java/openjdk/release":  "JAVA_VERSION=\"21.0.9\"\n",
	})
	got := javaDefaultHome(&afero.Afero{Fs: fsys}, resolveWith(nil), false)
	assert.Equal(t, "/opt/java/openjdk", got)
}

// Synthetic: macOS, where /usr/bin/java is a launcher stub and not a link.
// The newest runtime under /Library/Java/JavaVirtualMachines is the default,
// compared by version and not by name (zulu-8 sorts after temurin-21).
func TestJavaDefaultHomeMacOS(t *testing.T) {
	fsys := afero.NewMemMapFs()
	writeFiles(t, fsys, map[string]string{
		"/usr/bin/java": "",
		"/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/release": "JAVA_VERSION=\"17.0.9\"\n",
		"/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home/release": "JAVA_VERSION=\"21.0.1\"\n",
		"/Library/Java/JavaVirtualMachines/zulu-8.jdk/Contents/Home/release":     "JAVA_VERSION=\"1.8.0_392\"\n",
	})
	afs := &afero.Afero{Fs: fsys}
	assert.Equal(t, "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home", javaDefaultHome(afs, resolveWith(nil), true))
	// The stub is not a JVM home, so a Linux reading of the same tree finds none.
	assert.Equal(t, "", javaDefaultHome(afs, resolveWith(nil), false))
}

// Synthetic: no Java at all. The default must be empty, not a guess.
func TestJavaDefaultHomeNone(t *testing.T) {
	fsys := afero.NewMemMapFs()
	writeFiles(t, fsys, map[string]string{"/usr/bin/python3": ""})
	assert.Equal(t, "", javaDefaultHome(&afero.Afero{Fs: fsys}, resolveWith(nil), false))
}

// Measured: amazoncorretto:17, 2026-12-15, from `ls -l /usr/lib/jvm`. Eight
// alias names lead to one JDK directory. Fails if any alias is reported or if
// the JDK is reported more than once.
func TestDedupeJavaHomesCorretto(t *testing.T) {
	const real = "/usr/lib/jvm/java-17-amazon-corretto.aarch64"
	found := []string{
		"/usr/lib/jvm/java",
		"/usr/lib/jvm/java-17",
		"/usr/lib/jvm/java-17-amazon-corretto",
		real,
		"/usr/lib/jvm/java-17-openjdk",
		"/usr/lib/jvm/jre",
		"/usr/lib/jvm/jre-17",
		"/usr/lib/jvm/jre-17-openjdk",
		"/usr/lib/jvm/jre-openjdk",
	}
	resolved := map[string]string{}
	for _, p := range found {
		resolved[p] = real
	}
	assert.Equal(t, []string{real}, dedupeJavaHomes(found, resolved))
}

// Measured: Ubuntu 24.04 /usr/lib/jvm with openjdk-8, -11 and -21, 2026-12-15:
// the java-1.N.0 names are links to the JDK directories, and the .jinfo files
// are not homes.
func TestJavaRuntimeCandidatesUbuntu(t *testing.T) {
	fsys := afero.NewMemMapFs()
	writeFiles(t, fsys, map[string]string{
		"/usr/lib/jvm/.java-1.11.0-openjdk-arm64.jinfo":  "",
		"/usr/lib/jvm/java-11-openjdk-arm64/bin/java":    "",
		"/usr/lib/jvm/java-11-openjdk-arm64/release":     "",
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java":    "",
		"/usr/lib/jvm/java-21-openjdk-arm64/release":     "",
		"/usr/lib/jvm/java-8-openjdk-arm64/bin/java":     "",
		"/usr/lib/jvm/java-8-openjdk-arm64/jre/bin/java": "",
		// not a JVM home: no release file and no launcher
		"/opt/jdk-tools/README": "",
	})
	got := javaRuntimeCandidates(&afero.Afero{Fs: fsys}, nil)
	assert.Equal(t, []string{
		"/usr/lib/jvm/java-11-openjdk-arm64",
		"/usr/lib/jvm/java-21-openjdk-arm64",
		"/usr/lib/jvm/java-8-openjdk-arm64",
	}, got)
}

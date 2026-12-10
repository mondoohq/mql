// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: the java.security locations of eclipse-temurin:21-jre and
// eclipse-temurin:8-jre (/opt/java/openjdk), and of Fedora 43's
// java-21-openjdk-headless (/usr/lib/jvm/java-21-openjdk), 2026-12-09. The
// Java 8 JDK layout (jre/lib/security) is synthetic.
func TestJavaSecurityCandidates(t *testing.T) {
	fsys := afero.NewMemMapFs()
	for _, p := range []string{
		"/usr/lib/jvm/java-21-openjdk/conf/security/java.security",
		"/usr/lib/jvm/java-1.8.0/jre/lib/security/java.security",
		"/opt/java/openjdk/conf/security/java.security",
		"/opt/jdk8u422-b05-jre/lib/security/java.security",
		// not a java.security location
		"/usr/lib/jvm/java-21-openjdk/lib/security/cacerts",
	} {
		require.NoError(t, afero.WriteFile(fsys, p, []byte("x=1\n"), 0o644))
	}
	got := javaSecurityCandidates(&afero.Afero{Fs: fsys}, nil)
	sort.Strings(got)
	assert.Equal(t, []string{
		"/opt/java/openjdk/conf/security/java.security",
		"/opt/jdk8u422-b05-jre/lib/security/java.security",
		"/usr/lib/jvm/java-1.8.0/jre/lib/security/java.security",
		"/usr/lib/jvm/java-21-openjdk/conf/security/java.security",
	}, got)
}

// Measured: Ubuntu 27.04 daily with openjdk-21-jre-headless and
// openjdk-25-jre-headless, 2026-12-10, from `ls -l /usr/lib/jvm` and
// `ls -l /usr/lib/jvm/java-21-openjdk-amd64/conf/security`. Each JDK's
// java.security links to the copy under /etc, and the Debian compat name
// java-1.N.0-openjdk-amd64 links to the JDK directory. Fails if the alias is
// kept because it sorts first: java.securityConfigs then reported
// /usr/lib/jvm/java-1.21.0-openjdk-amd64/conf/security/java.security, and a
// check written against the JDK directory matched nothing.
func TestDedupeJavaSecurityPathsPrefersJDKDirectory(t *testing.T) {
	links := fakeLinks{
		"/usr/lib/jvm/java-1.21.0-openjdk-amd64":                         "java-21-openjdk-amd64",
		"/usr/lib/jvm/java-1.25.0-openjdk-amd64":                         "java-25-openjdk-amd64",
		"/usr/lib/jvm/java-21-openjdk-amd64/conf/security/java.security": "/etc/java-21-openjdk/security/java.security",
		"/usr/lib/jvm/java-25-openjdk-amd64/conf/security/java.security": "/etc/java-25-openjdk/security/java.security",
	}
	found := []string{
		"/usr/lib/jvm/java-1.21.0-openjdk-amd64/conf/security/java.security",
		"/usr/lib/jvm/java-21-openjdk-amd64/conf/security/java.security",
		"/usr/lib/jvm/java-1.25.0-openjdk-amd64/conf/security/java.security",
		"/usr/lib/jvm/java-25-openjdk-amd64/conf/security/java.security",
	}
	homes := javaSecurityHomes(found)
	real := map[string]string{}
	for _, p := range found {
		r, err := resolveSymlinks(links, p)
		require.NoError(t, err)
		real[p] = r
		r, err = resolveSymlinks(links, homes[p])
		require.NoError(t, err)
		real[homes[p]] = r
	}
	assert.Equal(t, "/etc/java-21-openjdk/security/java.security", real[found[0]])

	assert.Equal(t, []string{
		"/usr/lib/jvm/java-21-openjdk-amd64/conf/security/java.security",
		"/usr/lib/jvm/java-25-openjdk-amd64/conf/security/java.security",
	}, dedupeJavaSecurityPaths(found, homes, real))
}

// Synthetic: no target showed these. A Java 8 layout maps to the directory
// that holds jre/lib/security, and a path that is no java.security location
// has no JVM directory. When no JVM directory could be resolved (a connection
// that reads no links and runs no commands), the smallest name is kept as
// before.
func TestJavaSecurityHomes(t *testing.T) {
	homes := javaSecurityHomes([]string{
		"/usr/lib/jvm/java-1.8.0/jre/lib/security/java.security",
		"/opt/java/openjdk/conf/security/java.security",
		"/etc/java.security",
	})
	assert.Equal(t, map[string]string{
		"/usr/lib/jvm/java-1.8.0/jre/lib/security/java.security": "/usr/lib/jvm/java-1.8.0/jre",
		"/opt/java/openjdk/conf/security/java.security":          "/opt/java/openjdk",
	}, homes)

	found := []string{"/usr/lib/jvm/b/conf/security/java.security", "/usr/lib/jvm/a/conf/security/java.security"}
	real := map[string]string{found[0]: "/etc/x", found[1]: "/etc/x"}
	assert.Equal(t, []string{"/usr/lib/jvm/a/conf/security/java.security"},
		dedupeJavaSecurityPaths(found, javaSecurityHomes(found), real))
}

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

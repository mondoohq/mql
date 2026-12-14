// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"archive/zip"
	"bytes"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/java"
)

// writeTestJar writes a jar holding only the given pom.properties.
func writeTestJar(t *testing.T, fs afero.Fs, path, groupID, artifactID, version string) {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("META-INF/maven/" + groupID + "/" + artifactID + "/pom.properties")
	require.NoError(t, err)
	_, err = f.Write([]byte("artifactId=" + artifactID + "\ngroupId=" + groupID + "\nversion=" + version + "\n"))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, afero.WriteFile(fs, path, buf.Bytes(), 0o644))
}

// suseJavaFs is /usr/share/java on SLES 15 SP7 with the log4j and jackson
// rpms installed: the JPackage layout keeps a package's jars in its own
// subdirectory, next to top-level jars from other packages. The pom.properties
// coordinates are the ones in the rpm's jars.
func suseJavaFs(t *testing.T) *afero.Afero {
	fs := afero.NewMemMapFs()
	writeTestJar(t, fs, "/usr/share/java/jackson-core.jar", "com.fasterxml.jackson.core", "jackson-core", "2.18.11")
	writeTestJar(t, fs, "/usr/share/java/log4j/log4j-core.jar", "org.apache.logging.log4j", "log4j-core", "2.26.1")
	writeTestJar(t, fs, "/usr/share/java/log4j/log4j-api.jar", "org.apache.logging.log4j", "log4j-api", "2.26.1")
	writeTestJar(t, fs, "/usr/share/java/jackson-dataformats/jackson-dataformat-xml.jar", "com.fasterxml.jackson.dataformat", "jackson-dataformat-xml", "2.18.11")
	// Two levels down: past javaArchiveSearchDepth.
	writeTestJar(t, fs, "/usr/share/java/a/b/too-deep.jar", "example", "too-deep", "1.0")
	return &afero.Afero{Fs: fs}
}

func packageNames(pkgs []*languages.Package) []string {
	res := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		res = append(res, p.Name+"@"+p.Version)
	}
	return res
}

// Fails if the default search goes back to globbing <dir>/*.jar: log4j-core
// in /usr/share/java/log4j is then missed and a log4j version check passes on
// a host that has it installed. Also fails if the depth bound is dropped.
func TestJavaDefaultsFindJPackageSubdirectories(t *testing.T) {
	afs := suseJavaFs(t)
	_, transitive, files := collectJavaDefaults(afs, []string{"/usr/share/java"})
	assert.ElementsMatch(t, []string{
		"com.fasterxml.jackson.core:jackson-core@2.18.11",
		"com.fasterxml.jackson.dataformat:jackson-dataformat-xml@2.18.11",
		"org.apache.logging.log4j:log4j-api@2.26.1",
		"org.apache.logging.log4j:log4j-core@2.26.1",
	}, packageNames(transitive))
	assert.Contains(t, files, "/usr/share/java/log4j/log4j-core.jar")
	assert.NotContains(t, files, "/usr/share/java/a/b/too-deep.jar")
}

// java.packages(path: "/usr/share/java") goes through collectJavaFromDir.
// Fails if it skips subdirectories again.
func TestJavaPathDirFindsJPackageSubdirectories(t *testing.T) {
	afs := suseJavaFs(t)
	_, _, transitive, files := collectJavaFromDir(afs, "/usr/share/java")
	assert.Contains(t, packageNames(transitive), "org.apache.logging.log4j:log4j-core@2.26.1")
	assert.Contains(t, files, "/usr/share/java/jackson-dataformats/jackson-dataformat-xml.jar")
	assert.NotContains(t, files, "/usr/share/java/a/b/too-deep.jar")
}

// Fails if the depth argument is off by one (depth 0 must not enter any
// subdirectory, depth 1 must reach <dir>/a but not <dir>/a/b), or if
// non-matching files are listed.
func TestFindJavaArchivesDepth(t *testing.T) {
	fs := afero.NewMemMapFs()
	for _, p := range []string{"/d/top.jar", "/d/README", "/d/a/one.jar", "/d/a/b/two.jar", "/d/a/b/c/three.jar"} {
		require.NoError(t, afero.WriteFile(fs, p, []byte("x"), 0o644))
	}
	afs := &afero.Afero{Fs: fs}
	isJar := func(name string) bool { return len(name) > 4 && name[len(name)-4:] == ".jar" }

	assert.Equal(t, []string{"/d/top.jar"}, findJavaArchives(afs, "/d", 0, isJar))
	assert.Equal(t, []string{"/d/top.jar", "/d/a/one.jar"}, findJavaArchives(afs, "/d", 1, isJar))
	assert.Empty(t, findJavaArchives(afs, "/missing", 2, isJar))
}

// Application directories stay top-level: their node_modules and vendor
// trees made a default scan over SSH with --sudo take minutes when every
// default path was walked. Fails if the subdirectory walk is applied to every
// default path rather than defaultJavaArchiveTrees.
func TestJavaDefaultsWalkOnlyArchiveTrees(t *testing.T) {
	afs := suseJavaFs(t)
	writeTestJar(t, afs.Fs, "/opt/app.jar", "example", "app", "1.0")
	writeTestJar(t, afs.Fs, "/opt/someapp/lib/nested.jar", "example", "nested", "1.0")
	_, _, files := collectJavaDefaults(afs, []string{"/opt", "/usr/share/java"})
	assert.Contains(t, files, "/opt/app.jar")
	assert.Contains(t, files, "/usr/share/java/log4j/log4j-core.jar")
	assert.NotContains(t, files, "/opt/someapp/lib/nested.jar")
}

// testJarBytes is a jar holding the given pom.properties and, under
// BOOT-INF/lib/, the given nested jars.
func testJarBytes(t *testing.T, groupID, artifactID, version string, nested map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("META-INF/maven/" + groupID + "/" + artifactID + "/pom.properties")
	require.NoError(t, err)
	_, err = f.Write([]byte("artifactId=" + artifactID + "\ngroupId=" + groupID + "\nversion=" + version + "\n"))
	require.NoError(t, err)
	for name, data := range nested {
		f, err := w.Create("BOOT-INF/lib/" + name)
		require.NoError(t, err)
		_, err = f.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// javaPackageLocations lists the files the packages named name were found in,
// one per package, as java.packages.list reports them.
func javaPackageLocations(pkgs []*languages.Package, name string) []string {
	var res []string
	for _, p := range pkgs {
		if p.Name == name {
			res = append(res, javaPackageFile(p))
		}
	}
	return res
}

const log4jCore = "org.apache.logging.log4j:log4j-core"

// Measured: ubuntu:24.04 with liblog4j2-java 2.19.0 (2026-12-04), plus a
// copy of the jar under /opt. Every copy is its own package, so a query for
// the vulnerable version finds each file. Fails if packages are deduplicated
// by name@version again.
func TestJavaPackagesKeepEveryCopy(t *testing.T) {
	fs := afero.NewMemMapFs()
	writeTestJar(t, fs, "/usr/share/java/log4j-core.jar", "org.apache.logging.log4j", "log4j-core", "2.19.0")
	writeTestJar(t, fs, "/opt/log4j-core-2.19.0.jar", "org.apache.logging.log4j", "log4j-core", "2.19.0")
	afs := &afero.Afero{Fs: fs}

	_, transitive, _ := collectJavaDefaults(afs, []string{"/opt", "/usr/share/java"})
	got := deduplicatePackages(transitive, nil)
	assert.ElementsMatch(t, []string{
		"/opt/log4j-core-2.19.0.jar",
		"/usr/share/java/log4j-core.jar",
	}, javaPackageLocations(got, log4jCore))
}

// Synthetic: one file reported twice; no target showed this. A pom.xml
// dependency is in both the direct and the transitive list, and a jar under a
// search path listed twice is scanned twice. Each must stay one package.
// Fails if the file is dropped from the key, or if nothing is deduplicated.
func TestJavaPackagesSameFileOnce(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/app/pom.xml", []byte(`<project>
  <groupId>example</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.19.0</version></dependency>
  </dependencies>
</project>`), 0o644))
	writeTestJar(t, fs, "/opt/log4j-core.jar", "org.apache.logging.log4j", "log4j-core", "2.19.0")
	afs := &afero.Afero{Fs: fs}

	_, direct, transitive, _ := collectFromPomXml(afs, "/app/pom.xml")
	require.Len(t, direct, 1)
	got := deduplicatePackages(append(transitive, direct...), nil)
	assert.Equal(t, []string{"/app/pom.xml"}, javaPackageLocations(got, log4jCore))

	_, transitive, _ = collectJavaDefaults(afs, []string{"/opt", "/opt"})
	require.Len(t, transitive, 2)
	got = deduplicatePackages(transitive, nil)
	assert.Equal(t, []string{"/opt/log4j-core.jar"}, javaPackageLocations(got, log4jCore))
}

// Measured: ubuntu:24.04 with liblog4j2-java 2.19.0 (2026-12-04) ships
// /usr/share/java/log4j-core-2.19.0.jar -> log4j-core.jar. The link sorts
// first, so it is scanned first; the package must be reported once, under the
// file's own name. Fails if links are not resolved, or if the first name seen
// is kept.
func TestJavaPackagesSymlinkOnce(t *testing.T) {
	fs := afero.NewMemMapFs()
	// MemMapFs has no links: the link is a second copy, and fakeLinks says
	// what it points at.
	writeTestJar(t, fs, "/usr/share/java/log4j-core-2.19.0.jar", "org.apache.logging.log4j", "log4j-core", "2.19.0")
	writeTestJar(t, fs, "/usr/share/java/log4j-core.jar", "org.apache.logging.log4j", "log4j-core", "2.19.0")
	afs := &afero.Afero{Fs: fs}
	links := fakeLinks{"/usr/share/java/log4j-core-2.19.0.jar": "log4j-core.jar"}

	_, transitive, _ := collectJavaDefaults(afs, []string{"/usr/share/java"})
	require.Equal(t, "/usr/share/java/log4j-core-2.19.0.jar", javaPackageFile(transitive[0]))
	realPaths := map[string]string{}
	for _, p := range javaEvidenceFiles(transitive) {
		r, err := resolveSymlinks(links, p)
		require.NoError(t, err)
		realPaths[p] = r
	}
	got := deduplicatePackages(transitive, realPaths)
	assert.Equal(t, []string{"/usr/share/java/log4j-core.jar"}, javaPackageLocations(got, log4jCore))
}

// Synthetic: a Spring Boot fat jar holding log4j-core under BOOT-INF/lib, with
// the same jar also extracted next to it; no target showed this. The nested
// and the extracted jar are two copies and both are reported; the fat jar
// reached a second time through a link to it is not. Fails if the entry inside
// the archive is dropped from the key, or if links to the archive are not
// resolved.
func TestJavaPackagesFatJarNestedAndExtracted(t *testing.T) {
	fs := afero.NewMemMapFs()
	nested := testJarBytes(t, "org.apache.logging.log4j", "log4j-core", "2.19.0", nil)
	fat := testJarBytes(t, "example", "app", "1.0", map[string][]byte{"log4j-core-2.19.0.jar": nested})
	require.NoError(t, afero.WriteFile(fs, "/opt/app/app.jar", fat, 0o644))
	require.NoError(t, afero.WriteFile(fs, "/opt/app/current.jar", fat, 0o644))
	require.NoError(t, afero.WriteFile(fs, "/opt/app/lib/log4j-core-2.19.0.jar", nested, 0o644))
	afs := &afero.Afero{Fs: fs}
	links := fakeLinks{"/opt/app/current.jar": "app.jar"}

	_, _, transitive, _ := collectJavaFromDir(afs, "/opt/app")
	realPaths := map[string]string{}
	for _, p := range javaEvidenceFiles(transitive) {
		r, err := resolveSymlinks(links, p)
		require.NoError(t, err)
		realPaths[p] = r
	}
	got := deduplicatePackages(transitive, realPaths)
	assert.ElementsMatch(t, []string{
		"/opt/app/app.jar!BOOT-INF/lib/log4j-core-2.19.0.jar",
		"/opt/app/lib/log4j-core-2.19.0.jar",
	}, javaPackageLocations(got, log4jCore))
	assert.Equal(t, []string{"/opt/app/app.jar"}, javaPackageLocations(got, "example:app"))
}

// Synthetic: the files handed to the link resolution; no target showed this.
// A nested jar is named by its outer archive, each file once. Fails if the
// entry name is passed on (readlink -f on "a.jar!lib/x.jar" fails) or if
// files repeat.
func TestJavaEvidenceFiles(t *testing.T) {
	pkg := func(path string) *languages.Package {
		return &languages.Package{EvidenceList: java.NewEvidenceList([]string{path})}
	}
	assert.Equal(t, []string{"/opt/app.jar", "/opt/b.jar"}, javaEvidenceFiles([]*languages.Package{
		pkg("/opt/app.jar"),
		pkg("/opt/app.jar!BOOT-INF/lib/x.jar"),
		pkg("/opt/b.jar"),
		{Name: "no-evidence"},
	}))
}

// Measured: ubuntu:24.04 with jenkins.war 2.580.3 from get.jenkins.io at
// /usr/share/java/jenkins.war, where the Jenkins rpm installs it, and a copy
// at /opt/JENKINS.JAR (2026-12-04). Synthetic: the .ear, and the text file
// that must be ignored. The default scan reads the same archives as
// java.packages(path:). Fails if the default scan matches on a
// case-sensitive ".jar" suffix again.
func TestJavaDefaultsScanAllArchiveTypes(t *testing.T) {
	fs := afero.NewMemMapFs()
	writeTestJar(t, fs, "/usr/share/java/jenkins.war", "org.jenkins-ci.main", "jenkins-war", "2.580.3")
	writeTestJar(t, fs, "/opt/JENKINS.JAR", "org.jenkins-ci.main", "jenkins-war", "2.580.3")
	writeTestJar(t, fs, "/opt/app.ear", "example", "app-ear", "1.0")
	require.NoError(t, afero.WriteFile(fs, "/usr/share/java/notes.txt", []byte("not an archive"), 0o644))
	afs := &afero.Afero{Fs: fs}

	_, transitive, files := collectJavaDefaults(afs, []string{"/opt", "/usr/share/java"})
	assert.ElementsMatch(t, []string{
		"/opt/JENKINS.JAR",
		"/opt/app.ear",
		"/usr/share/java/jenkins.war",
	}, files)
	assert.ElementsMatch(t, []string{
		"example:app-ear@1.0",
		"org.jenkins-ci.main:jenkins-war@2.580.3",
		"org.jenkins-ci.main:jenkins-war@2.580.3",
	}, packageNames(transitive))
}

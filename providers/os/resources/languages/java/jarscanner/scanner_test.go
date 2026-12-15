// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package jarscanner

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/languages"
)

// createTestJar creates a minimal JAR file with the given entries.
func createTestJar(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)

	for name, content := range entries {
		f, err := w.Create(name)
		require.NoError(t, err)
		_, err = f.Write([]byte(content))
		require.NoError(t, err)
	}

	require.NoError(t, w.Close())
	return buf.Bytes()
}

func TestScanZipDataWithPomProperties(t *testing.T) {
	jarData := createTestJar(t, map[string]string{
		"META-INF/maven/org.apache.commons/commons-lang3/pom.properties": `groupId=org.apache.commons
artifactId=commons-lang3
version=3.12.0
`,
		"META-INF/MANIFEST.MF": `Manifest-Version: 1.0
Implementation-Title: commons-lang3
Implementation-Version: 3.12.0
`,
	})

	packages, err := scanZipData(jarData, "/app/libs/commons-lang3-3.12.0.jar", 0, newScanState())
	require.NoError(t, err)
	require.Equal(t, 1, len(packages))

	// Should prefer pom.properties over MANIFEST.MF
	assert.Equal(t, "org.apache.commons:commons-lang3", packages[0].Name)
	assert.Equal(t, "3.12.0", packages[0].Version)
	assert.Equal(t, "pkg:maven/org.apache.commons/commons-lang3@3.12.0", packages[0].Purl)
}

func TestScanZipDataManifestFallback(t *testing.T) {
	jarData := createTestJar(t, map[string]string{
		"META-INF/MANIFEST.MF": `Manifest-Version: 1.0
Implementation-Title: my-library
Implementation-Version: 2.0.0
Implementation-Vendor: Example Corp
`,
	})

	packages, err := scanZipData(jarData, "/app/libs/my-library.jar", 0, newScanState())
	require.NoError(t, err)
	require.Equal(t, 1, len(packages))

	// Falls back to MANIFEST.MF when no pom.properties
	assert.Equal(t, "my-library", packages[0].Name)
	assert.Equal(t, "2.0.0", packages[0].Version)
}

func TestScanZipDataNestedJar(t *testing.T) {
	// Create an inner JAR
	innerJar := createTestJar(t, map[string]string{
		"META-INF/maven/com.google.guava/guava/pom.properties": `groupId=com.google.guava
artifactId=guava
version=31.1-jre
`,
	})

	// Create an outer fat JAR containing the inner JAR in BOOT-INF/lib/
	var outerBuf bytes.Buffer
	outerWriter := zip.NewWriter(&outerBuf)

	// Add the main app's pom.properties
	f, err := outerWriter.Create("META-INF/maven/com.example/myapp/pom.properties")
	require.NoError(t, err)
	_, err = f.Write([]byte("groupId=com.example\nartifactId=myapp\nversion=1.0.0\n"))
	require.NoError(t, err)

	// Add the nested JAR
	f, err = outerWriter.Create("BOOT-INF/lib/guava-31.1-jre.jar")
	require.NoError(t, err)
	_, err = f.Write(innerJar)
	require.NoError(t, err)

	require.NoError(t, outerWriter.Close())

	packages, err := scanZipData(outerBuf.Bytes(), "/app/myapp.jar", 0, newScanState())
	require.NoError(t, err)

	// Should find both the outer app and the nested guava JAR
	assert.Equal(t, 2, len(packages))

	names := map[string]bool{}
	for _, p := range packages {
		names[p.Name] = true
	}
	assert.True(t, names["com.example:myapp"])
	assert.True(t, names["com.google.guava:guava"])
}

func TestIsArchive(t *testing.T) {
	assert.True(t, IsArchive("commons-lang3.jar"))
	assert.True(t, IsArchive("myapp.war"))
	assert.True(t, IsArchive("enterprise.ear"))
	assert.True(t, IsArchive("/path/to/file.JAR"))
	assert.False(t, IsArchive("readme.txt"))
	assert.False(t, IsArchive("pom.xml"))
}

func TestScanArchiveIntegration(t *testing.T) {
	// Create a temp JAR file on disk
	jarData := createTestJar(t, map[string]string{
		"META-INF/maven/org.example/test-lib/pom.properties": `groupId=org.example
artifactId=test-lib
version=1.0.0
`,
	})

	tmpDir := t.TempDir()
	jarPath := filepath.Join(tmpDir, "test-lib-1.0.0.jar")
	require.NoError(t, os.WriteFile(jarPath, jarData, 0644))

	// Use afero OsFs to test the full path
	afs := aferoFromDir(tmpDir)
	packages, err := ScanArchive(afs, jarPath)
	require.NoError(t, err)
	require.Equal(t, 1, len(packages))
	assert.Equal(t, "org.example:test-lib", packages[0].Name)
}

func aferoFromDir(_ string) *afero.Afero {
	return &afero.Afero{Fs: afero.NewOsFs()}
}

// Debian's liblightcouch-java 0.0.6 (Debian 11): pom.properties has no groupId,
// the group is only in the entry path.
func TestScanZipDataPomPropertiesWithoutGroupId(t *testing.T) {
	jarData := createTestJar(t, map[string]string{
		"META-INF/maven/org.lightcouch/lightcouch/pom.properties": "#Created by Apache Maven 3.6.3\nartifactId=lightcouch\nversion=0.0.6\n",
	})

	packages, err := scanZipData(jarData, "/usr/share/java/lightcouch.jar", 0, newScanState())
	require.NoError(t, err)
	require.Equal(t, 1, len(packages))
	assert.Equal(t, "org.lightcouch:lightcouch", packages[0].Name)
	assert.Equal(t, "pkg:maven/org.lightcouch/lightcouch@0.0.6", packages[0].Purl)
}

// Synthetic: an archive over MaxArchiveSize; no target showed this. The
// default java.packages scan reads .war files, which can be large, so the size
// is checked before the file is read. The file is sparse and not a zip: if it
// were read, the scan would fail to parse it and return an error. Fails if the
// size check is dropped or moved after the read.
func TestScanArchiveSkipsOversized(t *testing.T) {
	p := filepath.Join(t.TempDir(), "huge.war")
	f, err := os.Create(p)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(MaxArchiveSize+1))
	require.NoError(t, f.Close())

	pkgs, err := ScanArchive(&afero.Afero{Fs: afero.NewOsFs()}, p)
	require.NoError(t, err)
	assert.Nil(t, pkgs)
}

// zipEntry is one entry of a test archive, in order.
type zipEntry struct {
	name string
	data []byte
}

// createOrderedZip builds a zip in memory with its entries in the given order.
func createOrderedZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		f, err := w.Create(e.name)
		require.NoError(t, err)
		_, err = f.Write(e.data)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func pomJar(t *testing.T, group, artifact, version string) []byte {
	t.Helper()
	return createTestJar(t, map[string]string{
		"META-INF/maven/" + group + "/" + artifact + "/pom.properties": "groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n",
	})
}

func packageNames(pkgs []*languages.Package) []string {
	var names []string
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	return names
}

func evidenceOf(pkgs []*languages.Package, name string) string {
	for _, p := range pkgs {
		if p.Name == name && len(p.EvidenceList) > 0 {
			return p.EvidenceList[0].Value
		}
	}
	return ""
}

// Synthetic: an application jar that has no pom.properties of its own but
// bundles a library that has one. The application is identified by its
// MANIFEST.MF; the nested library's pom.properties must not suppress that.
// Fails if the manifest fallback is decided for the whole scan instead of per
// archive.
func TestScanZipDataManifestFallbackIsPerArchive(t *testing.T) {
	outer := createOrderedZip(t,
		zipEntry{"META-INF/MANIFEST.MF", []byte("Manifest-Version: 1.0\nImplementation-Title: my-app\nImplementation-Version: 4.2.0\n")},
		zipEntry{"BOOT-INF/lib/guava-31.1-jre.jar", pomJar(t, "com.google.guava", "guava", "31.1-jre")},
	)

	pkgs, err := scanZipData(outer, "/app/my-app.jar", 0, newScanState())
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"my-app", "com.google.guava:guava"}, packageNames(pkgs))
}

// Synthetic: many nested jars whose sizes add up past the scan's byte budget.
// Each nested jar is under the per-archive limit, so only a budget shared
// across the scan stops the reads. Fails if nested reads are not charged to
// one budget.
func TestScanZipDataNestedReadsShareOneBudget(t *testing.T) {
	a := pomJar(t, "org.example", "a", "1.0.0")
	b := pomJar(t, "org.example", "b", "1.0.0")
	c := pomJar(t, "org.example", "c", "1.0.0")
	outer := createOrderedZip(t,
		zipEntry{"lib/a.jar", a},
		zipEntry{"lib/b.jar", b},
		zipEntry{"lib/c.jar", c},
	)

	st := newScanState()
	st.remaining = int64(len(a) + len(b)) // room for two of the three
	pkgs, err := scanZipData(outer, "/app/app.jar", 0, st)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"org.example:a", "org.example:b"}, packageNames(pkgs))
	assert.Equal(t, []string{"/app/app.jar!lib/c.jar"}, st.skipped)
}

// Synthetic: the budget is shared by every nesting level, so a jar two levels
// down is charged against the same bytes as its parent.
func TestScanZipDataBudgetCoversDeeperLevels(t *testing.T) {
	inner := pomJar(t, "org.example", "inner", "1.0.0")
	mid := createOrderedZip(t, zipEntry{"WEB-INF/lib/inner.jar", inner})
	outer := createOrderedZip(t, zipEntry{"lib/mid.war", mid})

	st := newScanState()
	st.remaining = int64(len(mid)) // the mid archive fits, its child does not
	pkgs, err := scanZipData(outer, "/app/app.ear", 0, st)
	require.NoError(t, err)
	assert.Empty(t, pkgs)
	assert.Equal(t, []string{"/app/app.ear!lib/mid.war!WEB-INF/lib/inner.jar"}, st.skipped)
}

// Synthetic: a nested jar larger than the per-archive limit. It used to be
// read up to the limit and parsed truncated; now it is skipped and reported.
func TestScanZipDataSkipsOversizedNestedArchive(t *testing.T) {
	big := pomJar(t, "org.example", "big-with-a-longer-name", "1.0.0")
	small := pomJar(t, "org.example", "small", "1.0.0")
	outer := createOrderedZip(t,
		zipEntry{"lib/big.jar", big},
		zipEntry{"lib/small.jar", small},
	)

	st := newScanState()
	st.maxEntry = int64(len(big) - 1)
	pkgs, err := scanZipData(outer, "/app/app.jar", 0, st)
	require.NoError(t, err)
	assert.Equal(t, []string{"org.example:small"}, packageNames(pkgs))
	assert.Equal(t, []string{"/app/app.jar!lib/big.jar"}, st.skipped)
}

// Synthetic: an EAR with a WAR module under lib/, and a fat jar that ships its
// dependencies as a zip under lib/. Both containers are opened, and the
// evidence keeps the archive!entry!entry form.
func TestScanZipDataRecursesIntoNestedContainers(t *testing.T) {
	war := createOrderedZip(t, zipEntry{"WEB-INF/lib/guava.jar", pomJar(t, "com.google.guava", "guava", "31.1-jre")})
	deps := createOrderedZip(t, zipEntry{"x.jar", pomJar(t, "org.example", "x", "1.0.0")})
	outer := createOrderedZip(t,
		zipEntry{"lib/web.war", war},
		zipEntry{"lib/deps.zip", deps},
		zipEntry{"lib/notes.txt", []byte("not an archive")},
	)

	pkgs, err := scanZipData(outer, "/app/app.ear", 0, newScanState())
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"com.google.guava:guava", "org.example:x"}, packageNames(pkgs))
	assert.Equal(t, "/app/app.ear!lib/web.war!WEB-INF/lib/guava.jar", evidenceOf(pkgs, "com.google.guava:guava"))
	assert.Equal(t, "/app/app.ear!lib/deps.zip!x.jar", evidenceOf(pkgs, "org.example:x"))
}

// Synthetic: archives nested deeper than the depth cap are not opened.
func TestScanZipDataStopsAtDepthCap(t *testing.T) {
	data := pomJar(t, "org.example", "deepest", "1.0.0")
	for range maxNestingDepth + 1 {
		data = createOrderedZip(t, zipEntry{"lib/n.jar", data})
	}
	pkgs, err := scanZipData(data, "/app/app.jar", 0, newScanState())
	require.NoError(t, err)
	assert.Empty(t, pkgs)
}

func TestIsNestedLibEntry(t *testing.T) {
	assert.True(t, IsNestedLibEntry("WEB-INF/lib/a.jar"))
	assert.True(t, IsNestedLibEntry("BOOT-INF/lib/a.jar"))
	assert.True(t, IsNestedLibEntry("lib/a.jar"))
	assert.False(t, IsNestedLibEntry("classes/a.jar"))
	assert.False(t, IsNestedLibEntry("META-INF/lib.txt"))
}

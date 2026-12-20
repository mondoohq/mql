// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package jarscanner

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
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

const testManifest = "Manifest-Version: 1.0\nImplementation-Title: my-app\nImplementation-Version: 4.2.0\n"

func pomEntry(group, artifact, version string) zipEntry {
	return zipEntry{
		"META-INF/maven/" + group + "/" + artifact + "/pom.properties",
		[]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n"),
	}
}

func selfName(a *Archive) string {
	if a == nil || a.Self == nil {
		return ""
	}
	return a.Self.Name
}

func evidence(p *languages.Package) string {
	if p == nil || len(p.EvidenceList) == 0 {
		return ""
	}
	return p.EvidenceList[0].Value
}

// Synthetic: in-memory archives that name themselves by pom.properties,
// by MANIFEST.MF, by several pom.properties (a shaded jar), or not at all.
func TestScanBytesSelf(t *testing.T) {
	tests := []struct {
		name     string
		evidence string
		entries  []zipEntry
		packages []string
		self     string
		selfFrom string
	}{
		{
			name:     "pom.properties",
			evidence: "/app/guava-31.1-jre.jar",
			entries: []zipEntry{
				{"META-INF/MANIFEST.MF", []byte(testManifest)},
				pomEntry("com.google.guava", "guava", "31.1-jre"),
			},
			packages: []string{"com.google.guava:guava"},
			self:     "com.google.guava:guava",
			selfFrom: "META-INF/maven/com.google.guava/guava/pom.properties",
		},
		{
			name:     "manifest fallback",
			evidence: "/app/my-app.jar",
			entries:  []zipEntry{{"META-INF/MANIFEST.MF", []byte(testManifest)}},
			packages: []string{"my-app"},
			self:     "my-app",
			selfFrom: "META-INF/MANIFEST.MF",
		},
		{
			name:     "shaded jar named after one of its poms",
			evidence: "/app/tool-2.0.0.jar",
			entries: []zipEntry{
				pomEntry("com.google.guava", "guava", "31.1-jre"),
				pomEntry("org.example", "tool", "2.0.0"),
				pomEntry("org.example", "to", "1.0.0"),
			},
			packages: []string{"com.google.guava:guava", "org.example:tool", "org.example:to"},
			self:     "org.example:tool",
			selfFrom: "META-INF/maven/org.example/tool/pom.properties",
		},
		{
			name:     "shaded jar named after none of its poms",
			evidence: "/app/bundle.jar",
			entries: []zipEntry{
				pomEntry("com.google.guava", "guava", "31.1-jre"),
				pomEntry("org.example", "tool", "2.0.0"),
				{"META-INF/MANIFEST.MF", []byte(testManifest)},
			},
			packages: []string{"com.google.guava:guava", "org.example:tool"},
		},
		{
			name:     "nothing to identify",
			evidence: "/app/empty.jar",
			entries:  []zipEntry{{"readme.txt", []byte("hi")}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := ScanBytes(createOrderedZip(t, tc.entries...), tc.evidence, ScanOptions{})
			require.NoError(t, err)
			assert.Equal(t, tc.evidence, a.Evidence)
			assert.Equal(t, 0, a.Depth)
			assert.Equal(t, tc.packages, packageNames(a.Packages))
			assert.Equal(t, tc.self, selfName(a))
			assert.Equal(t, tc.selfFrom, a.SelfFrom)
			for _, p := range a.Packages {
				assert.Equal(t, tc.evidence, evidence(p))
			}
			assert.Empty(t, a.Nested)
			assert.Empty(t, a.Skipped)
			assert.False(t, a.Truncated)
		})
	}
}

// Synthetic: an EAR with a WAR module and a WebLogic APP-INF/lib/ library.
// The archive's own package and the archives it bundles are kept apart, and
// every nested archive and its packages carry the outer!entry evidence.
func TestScanBytesNestedSplit(t *testing.T) {
	war := createOrderedZip(t,
		pomEntry("org.example", "web", "1.0.0"),
		zipEntry{"WEB-INF/lib/guava.jar", pomJar(t, "com.google.guava", "guava", "31.1-jre")},
	)
	ear := createOrderedZip(t,
		zipEntry{"META-INF/MANIFEST.MF", []byte(testManifest)},
		zipEntry{"lib/web.war", war},
		zipEntry{"APP-INF/lib/weblogic-lib.jar", pomJar(t, "org.example", "weblogic-lib", "3.0.0")},
		zipEntry{"classes/ignored.jar", pomJar(t, "org.example", "ignored", "1.0.0")},
	)

	a, err := ScanBytes(ear, "/srv/app.ear", ScanOptions{})
	require.NoError(t, err)
	assert.Equal(t, "my-app", selfName(a))
	assert.Equal(t, "META-INF/MANIFEST.MF", a.SelfFrom)
	require.Len(t, a.Nested, 2)

	web := a.Nested[0]
	assert.Equal(t, "/srv/app.ear!lib/web.war", web.Evidence)
	assert.Equal(t, 1, web.Depth)
	assert.Equal(t, "org.example:web", selfName(web))
	assert.Equal(t, "/srv/app.ear!lib/web.war", evidence(web.Self))
	require.Len(t, web.Nested, 1)
	assert.Equal(t, "/srv/app.ear!lib/web.war!WEB-INF/lib/guava.jar", web.Nested[0].Evidence)
	assert.Equal(t, 2, web.Nested[0].Depth)
	assert.Equal(t, "/srv/app.ear!lib/web.war!WEB-INF/lib/guava.jar", evidence(web.Nested[0].Self))

	wl := a.Nested[1]
	assert.Equal(t, "/srv/app.ear!APP-INF/lib/weblogic-lib.jar", wl.Evidence)
	assert.Equal(t, "org.example:weblogic-lib", selfName(wl))

	assert.Equal(t,
		[]string{"my-app", "org.example:web", "com.google.guava:guava", "org.example:weblogic-lib"},
		packageNames(a.AllPackages()))
}

// Synthetic: a fat jar with nested jars and a nested zip. With zero options,
// ScanBytes finds what ScanArchive returns, in the same order: ScanArchive is
// built on it.
func TestScanBytesMatchesFlatScan(t *testing.T) {
	data := createOrderedZip(t,
		pomEntry("org.example", "app", "1.0.0"),
		zipEntry{"BOOT-INF/lib/a.jar", pomJar(t, "org.example", "a", "1.0.0")},
		zipEntry{"lib/deps.zip", createOrderedZip(t, zipEntry{"x/b.jar", pomJar(t, "org.example", "b", "1.0.0")})},
	)
	flat, err := scanZipData(data, "/app/app.jar", 0, newScanState())
	require.NoError(t, err)
	a, err := ScanBytes(data, "/app/app.jar", ScanOptions{})
	require.NoError(t, err)
	assert.Equal(t, flat, a.AllPackages())
	assert.Equal(t, []string{"org.example:app", "org.example:a", "org.example:b"}, packageNames(flat))
}

// Synthetic: a zip that ships its jars inside another zip.
func TestScanBytesZipInZip(t *testing.T) {
	inner := createOrderedZip(t, zipEntry{"pkg/a.jar", pomJar(t, "org.example", "a", "1.0.0")})
	outer := createOrderedZip(t, zipEntry{"dist/inner.zip", inner})

	t.Run("default rule does not open a zip outside the lib dirs", func(t *testing.T) {
		a, err := ScanBytes(outer, "/dl/outer.zip", ScanOptions{})
		require.NoError(t, err)
		assert.Empty(t, a.Nested)
		assert.Empty(t, a.AllPackages())
	})

	t.Run("OpenNested opens it", func(t *testing.T) {
		opts := ScanOptions{OpenNested: func(a *Archive, name string) bool {
			return strings.HasSuffix(name, ".zip") || DefaultOpenNested(a, name)
		}}
		a, err := ScanBytes(outer, "/dl/outer.zip", opts)
		require.NoError(t, err)
		require.Len(t, a.Nested, 1)
		z := a.Nested[0]
		assert.Equal(t, "/dl/outer.zip!dist/inner.zip", z.Evidence)
		assert.Nil(t, z.Self)
		require.Len(t, z.Nested, 1)
		assert.Equal(t, "/dl/outer.zip!dist/inner.zip!pkg/a.jar", z.Nested[0].Evidence)
		assert.Equal(t, "org.example:a", selfName(z.Nested[0]))
	})
}

// Synthetic: OnEntry sees every entry and can veto metadata and nested
// archives.
func TestScanBytesOnEntry(t *testing.T) {
	data := createOrderedZip(t,
		zipEntry{"META-INF/MANIFEST.MF", []byte(testManifest)},
		pomEntry("org.example", "app", "1.0.0"),
		zipEntry{"lib/a.jar", pomJar(t, "org.example", "a", "1.0.0")},
	)

	t.Run("sees every entry of every level", func(t *testing.T) {
		var seen []string
		opts := ScanOptions{OnEntry: func(a *Archive, i int, f *zip.File) bool {
			seen = append(seen, a.Evidence+"#"+string(rune('0'+i))+":"+f.Name)
			return true
		}}
		a, err := ScanBytes(data, "/app.jar", opts)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"/app.jar#0:META-INF/MANIFEST.MF",
			"/app.jar#1:META-INF/maven/org.example/app/pom.properties",
			"/app.jar#2:lib/a.jar",
			"/app.jar!lib/a.jar#0:META-INF/maven/org.example/a/pom.properties",
		}, seen)
		assert.Equal(t, "org.example:app", selfName(a))
	})

	tests := []struct {
		name     string
		veto     string
		self     string
		selfFrom string
		all      []string
	}{
		{"veto pom falls back to manifest", "META-INF/maven/org.example/app/pom.properties", "my-app", "META-INF/MANIFEST.MF", []string{"my-app", "org.example:a"}},
		{"veto nested archive", "lib/a.jar", "org.example:app", "META-INF/maven/org.example/app/pom.properties", []string{"org.example:app"}},
		{"veto manifest", "META-INF/MANIFEST.MF", "org.example:app", "META-INF/maven/org.example/app/pom.properties", []string{"org.example:app", "org.example:a"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := ScanOptions{OnEntry: func(_ *Archive, _ int, f *zip.File) bool { return f.Name != tc.veto }}
			a, err := ScanBytes(data, "/app.jar", opts)
			require.NoError(t, err)
			assert.Equal(t, tc.self, selfName(a))
			assert.Equal(t, tc.selfFrom, a.SelfFrom)
			assert.Equal(t, tc.all, packageNames(a.AllPackages()))
			assert.Empty(t, a.Skipped)
		})
	}
}

// Synthetic: OpenNested opens only one of two nested jars.
func TestScanBytesOpenNestedDeclines(t *testing.T) {
	data := createOrderedZip(t,
		zipEntry{"WEB-INF/lib/a.jar", pomJar(t, "org.example", "a", "1.0.0")},
		zipEntry{"WEB-INF/lib/b.jar", pomJar(t, "org.example", "b", "1.0.0")},
	)
	var asked []string
	opts := ScanOptions{OpenNested: func(a *Archive, name string) bool {
		asked = append(asked, a.Evidence+"!"+name)
		return name == "WEB-INF/lib/b.jar"
	}}
	a, err := ScanBytes(data, "/app.war", opts)
	require.NoError(t, err)
	assert.Equal(t, []string{"/app.war!WEB-INF/lib/a.jar", "/app.war!WEB-INF/lib/b.jar", "/app.war!WEB-INF/lib/b.jar!META-INF/maven/org.example/b/pom.properties"}, asked)
	require.Len(t, a.Nested, 1)
	assert.Equal(t, "org.example:b", selfName(a.Nested[0]))
	assert.Empty(t, a.Skipped, "a declined archive is not skipped")
}

// Synthetic: each limit of ScanOptions stops the scan where it should.
func TestScanBytesLimits(t *testing.T) {
	small := pomJar(t, "org.example", "small", "1.0.0")
	big := pomJar(t, "org.example", "big-with-a-much-longer-name", "1.0.0")
	twoLevels := createOrderedZip(t, zipEntry{"lib/mid.jar", createOrderedZip(t, zipEntry{"lib/small.jar", small})})

	tests := []struct {
		name      string
		data      []byte
		opts      ScanOptions
		all       []string
		skipped   []string
		truncated bool
	}{
		{
			name:    "entry size",
			data:    createOrderedZip(t, zipEntry{"lib/big.jar", big}, zipEntry{"lib/small.jar", small}),
			opts:    ScanOptions{MaxEntrySize: int64(len(big) - 1)},
			all:     []string{"org.example:small"},
			skipped: []string{"/a.jar!lib/big.jar"},
		},
		{
			name:    "byte budget",
			data:    createOrderedZip(t, zipEntry{"lib/small.jar", small}, zipEntry{"lib/big.jar", big}),
			opts:    ScanOptions{MaxBytes: int64(len(small) + 1)},
			all:     []string{"org.example:small"},
			skipped: []string{"/a.jar!lib/big.jar"},
		},
		{
			name:    "depth",
			data:    twoLevels,
			opts:    ScanOptions{MaxDepth: 1},
			skipped: []string{"/a.jar!lib/mid.jar!lib/small.jar"},
		},
		{
			name:    "not a zip",
			data:    createOrderedZip(t, zipEntry{"lib/bad.jar", []byte("not a zip")}, zipEntry{"lib/small.jar", small}),
			all:     []string{"org.example:small"},
			skipped: []string{"/a.jar!lib/bad.jar"},
		},
		{
			name:      "entry budget at the top level",
			data:      createOrderedZip(t, zipEntry{"lib/small.jar", small}, zipEntry{"lib/big.jar", big}),
			opts:      ScanOptions{MaxEntries: 2},
			all:       []string{"org.example:small"},
			truncated: true,
		},
		{
			name: "entry budget used up exactly",
			data: createOrderedZip(t, zipEntry{"lib/small.jar", small}),
			opts: ScanOptions{MaxEntries: 2},
			all:  []string{"org.example:small"},
		},
		{
			name:      "entry budget in a nested archive",
			data:      twoLevels,
			opts:      ScanOptions{MaxEntries: 2},
			truncated: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := ScanBytes(tc.data, "/a.jar", tc.opts)
			require.NoError(t, err)
			assert.Equal(t, tc.all, packageNames(a.AllPackages()))
			assert.Equal(t, tc.skipped, a.AllSkipped())
			assert.Equal(t, tc.truncated, a.Truncated)
		})
	}
}

// Synthetic: a skipped archive is listed on the archive it is in, and a
// truncated walk marks every archive above it.
func TestScanBytesLimitsArePerArchive(t *testing.T) {
	small := pomJar(t, "org.example", "small", "1.0.0")
	mid := createOrderedZip(t, zipEntry{"lib/bad.jar", []byte("nope")}, zipEntry{"lib/small.jar", small}, zipEntry{"lib/more.jar", small})
	data := createOrderedZip(t, zipEntry{"lib/mid.jar", mid}, zipEntry{"lib/after.jar", small})

	a, err := ScanBytes(data, "/a.jar", ScanOptions{MaxEntries: 4})
	require.NoError(t, err)
	require.Len(t, a.Nested, 1)
	m := a.Nested[0]
	assert.Empty(t, a.Skipped)
	assert.Equal(t, []string{"/a.jar!lib/mid.jar!lib/bad.jar"}, m.Skipped)
	assert.True(t, m.Truncated)
	assert.True(t, a.Truncated)
	assert.Equal(t, []string{"org.example:small"}, packageNames(a.AllPackages()))
}

// Synthetic: data that is not a zip, and a zip with no entries.
func TestScanBytesMalformed(t *testing.T) {
	for name, data := range map[string][]byte{
		"nil":       nil,
		"empty":     {},
		"not a zip": []byte("PK\x03\x04 but not really"),
	} {
		t.Run(name, func(t *testing.T) {
			a, err := ScanBytes(data, "/bad.jar", ScanOptions{})
			assert.Error(t, err)
			assert.Nil(t, a)
		})
	}
	t.Run("empty zip", func(t *testing.T) {
		a, err := ScanBytes(createOrderedZip(t), "/empty.jar", ScanOptions{})
		require.NoError(t, err)
		assert.Equal(t, "/empty.jar", a.Evidence)
		assert.Nil(t, a.Self)
		assert.Empty(t, a.AllPackages())
	})
}

// Synthetic: nil archives are safe to ask.
func TestArchiveNilReceivers(t *testing.T) {
	var a *Archive
	assert.Nil(t, a.AllPackages())
	assert.Nil(t, a.AllSkipped())
	assert.False(t, DefaultOpenNested(nil, "x/a.jar"))
	assert.True(t, DefaultOpenNested(nil, "lib/a.jar"))
}

// Synthetic: the built-in rule for which entries are opened.
func TestDefaultOpenNested(t *testing.T) {
	jar := &Archive{Evidence: "/a.jar"}
	zipped := &Archive{Evidence: "/a.jar!lib/deps.zip"}
	assert.True(t, DefaultOpenNested(jar, "APP-INF/lib/a.jar"))
	assert.True(t, DefaultOpenNested(jar, "lib/deps.zip"))
	assert.False(t, DefaultOpenNested(jar, "x/a.jar"))
	assert.True(t, DefaultOpenNested(zipped, "x/a.jar"))
	assert.False(t, DefaultOpenNested(zipped, "x/deps.zip"))
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package jarscanner

import (
	"archive/zip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/languages"
)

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

// With zero options, ScanBytes finds what ScanArchive returns, in the same
// order: ScanArchive is built on it.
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

// A skipped archive is listed on the archive it is in, and a truncated walk
// marks every archive above it.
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

func TestArchiveNilReceivers(t *testing.T) {
	var a *Archive
	assert.Nil(t, a.AllPackages())
	assert.Nil(t, a.AllSkipped())
	assert.False(t, DefaultOpenNested(nil, "x/a.jar"))
	assert.True(t, DefaultOpenNested(nil, "lib/a.jar"))
}

func TestDefaultOpenNested(t *testing.T) {
	jar := &Archive{Evidence: "/a.jar"}
	zipped := &Archive{Evidence: "/a.jar!lib/deps.zip"}
	assert.True(t, DefaultOpenNested(jar, "APP-INF/lib/a.jar"))
	assert.True(t, DefaultOpenNested(jar, "lib/deps.zip"))
	assert.False(t, DefaultOpenNested(jar, "x/a.jar"))
	assert.True(t, DefaultOpenNested(zipped, "x/a.jar"))
	assert.False(t, DefaultOpenNested(zipped, "x/deps.zip"))
}

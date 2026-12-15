// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func historyBom() *Sbom {
	return &Sbom{
		Asset: &Asset{Name: "repo", Platform: &Platform{Name: "debian", Version: "12"}},
		HistoryCoverage: []*HistoryCoverage{
			{
				Lockfile:        "package-lock.json",
				Branch:          "main",
				RequestedSince:  "2025-01-01T00:00:00Z",
				Since:           "2025-01-03T10:00:00Z",
				Commits:         412,
				Truncated:       true,
				TruncatedReason: "max-commits",
				UnparsedCommits: 2,
			},
			{
				// The whole history was asked for, and the clone is shallow.
				Lockfile: "web/pnpm-lock.yaml",
				Branch:   "main",
				Since:    "2024-06-01T00:00:00Z",
				Commits:  17,
				Shallow:  true,
			},
			{
				// No commit was read: since stays empty.
				Lockfile: "tools/go.sum",
				Branch:   "release",
			},
		},
		Packages: []*Package{
			{
				Name:    "lodash",
				Version: "4.17.20",
				Purl:    "pkg:npm/lodash@4.17.20",
				Type:    "npm",
				PresenceIntervals: []*PresenceInterval{
					{
						// Added, removed ...
						Lockfile:    "package-lock.json",
						Branch:      "main",
						FirstCommit: "aaaa",
						FirstSeen:   "2025-01-03T10:00:00Z",
						AtWalkStart: true,
						LastCommit:  "bbbb",
						LastSeen:    "2025-02-01T09:00:00Z",
					},
					{
						// ... and added again, still there.
						Lockfile:    "package-lock.json",
						Branch:      "main",
						FirstCommit: "cccc",
						FirstSeen:   "2025-03-01T08:00:00Z",
						Open:        true,
					},
					{
						Lockfile:    "web/pnpm-lock.yaml",
						Branch:      "main",
						FirstCommit: "dddd",
						FirstSeen:   "2024-06-01T00:00:00Z",
						Open:        true,
					},
				},
			},
			{
				Name:    "left-pad",
				Version: "1.3.0",
				Purl:    "pkg:npm/left-pad@1.3.0",
				Type:    "npm",
			},
		},
		HistoricalPackages: []*HistoricalPackage{
			{
				// Installed for two days and rolled back before the head.
				Name:    "lodash",
				Version: "4.17.99",
				Purl:    "pkg:npm/lodash@4.17.99",
				Type:    "npm",
				PresenceIntervals: []*PresenceInterval{
					{
						Lockfile:    "package-lock.json",
						Branch:      "main",
						FirstCommit: "eeee",
						FirstSeen:   "2025-02-01T09:00:00Z",
						LastCommit:  "ffff",
						LastSeen:    "2025-02-03T09:00:00Z",
					},
				},
			},
			{
				// No purl was established.
				Name:    "event-stream",
				Version: "3.3.6",
				Type:    "npm",
				PresenceIntervals: []*PresenceInterval{
					{
						Lockfile:    "web/pnpm-lock.yaml",
						Branch:      "main",
						FirstCommit: "1111",
						FirstSeen:   "2024-06-01T00:00:00Z",
						AtWalkStart: true,
						LastCommit:  "2222",
						LastSeen:    "2024-07-01T00:00:00Z",
					},
					{
						Lockfile:    "web/pnpm-lock.yaml",
						Branch:      "main",
						FirstCommit: "3333",
						FirstSeen:   "2024-08-01T00:00:00Z",
						LastCommit:  "4444",
						LastSeen:    "2024-08-02T00:00:00Z",
					},
				},
			},
		},
	}
}

func assertHistoryKept(t *testing.T, in, out *Sbom) {
	t.Helper()
	require.Len(t, out.GetHistoryCoverage(), len(in.GetHistoryCoverage()))
	for i, want := range in.GetHistoryCoverage() {
		assert.True(t, proto.Equal(want, out.GetHistoryCoverage()[i]), "coverage %d: want %v, got %v", i, want, out.GetHistoryCoverage()[i])
	}
	for _, wantPkg := range in.GetPackages() {
		got := findPkg(t, out, wantPkg.GetName())
		require.Len(t, got.GetPresenceIntervals(), len(wantPkg.GetPresenceIntervals()), wantPkg.GetName())
		for i, want := range wantPkg.GetPresenceIntervals() {
			assert.True(t, proto.Equal(want, got.GetPresenceIntervals()[i]), "%s interval %d: want %v, got %v", wantPkg.GetName(), i, want, got.GetPresenceIntervals()[i])
		}
	}
	require.Len(t, out.GetHistoricalPackages(), len(in.GetHistoricalPackages()))
	for i, want := range in.GetHistoricalPackages() {
		assert.True(t, proto.Equal(want, out.GetHistoricalPackages()[i]), "historical package %d: want %v, got %v", i, want, out.GetHistoricalPackages()[i])
	}
	// A version that only appears in history is not installed: it never
	// becomes a package.
	for _, h := range in.GetHistoricalPackages() {
		for _, p := range out.GetPackages() {
			assert.False(t, p.GetName() == h.GetName() && p.GetVersion() == h.GetVersion(), "historical %s@%s listed as a package", h.GetName(), h.GetVersion())
		}
	}
}

func TestCycloneDXKeepsLockfileHistoryThroughRoundTrip(t *testing.T) {
	in := historyBom()
	assertHistoryKept(t, in, roundTrip(t, in))
}

func TestCycloneDXXMLKeepsLockfileHistoryThroughRoundTrip(t *testing.T) {
	in := historyBom()
	h := New(FormatCycloneDxXML)
	buf := bytes.Buffer{}
	require.NoError(t, h.Render(&buf, in))
	out, err := h.Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	assertHistoryKept(t, in, out)
}

func TestSPDXKeepsLockfileHistoryThroughRoundTrip(t *testing.T) {
	in := historyBom()
	h := New(FormatSpdxJSON)
	buf := bytes.Buffer{}
	require.NoError(t, h.Render(&buf, in))
	out, err := h.Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	assertHistoryKept(t, in, out)
}

// A historical version can have an open interval: the scanned tree differs
// from the head the walk ended at, so the walked head still has the version
// while the scan does not. The interval is kept open, with no last_commit and
// no last_seen, through every format, next to a closed one of the same
// version.
func TestHistoricalPackageKeepsOpenIntervalThroughRoundTrip(t *testing.T) {
	bom := func() *Sbom {
		return &Sbom{
			Asset: &Asset{Name: "repo", Platform: &Platform{Name: "debian", Version: "12"}},
			HistoryCoverage: []*HistoryCoverage{
				{Lockfile: "package-lock.json", Branch: "main", Since: "2025-01-03T10:00:00Z", Commits: 9},
			},
			Packages: []*Package{
				{Name: "left-pad", Version: "1.3.0", Purl: "pkg:npm/left-pad@1.3.0", Type: "npm"},
			},
			HistoricalPackages: []*HistoricalPackage{
				{
					// In the walked head, dropped by a change to the
					// lockfile that is not committed.
					Name:    "lodash",
					Version: "4.17.20",
					Purl:    "pkg:npm/lodash@4.17.20",
					Type:    "npm",
					PresenceIntervals: []*PresenceInterval{
						{
							Lockfile:    "package-lock.json",
							Branch:      "main",
							FirstCommit: "aaaa",
							FirstSeen:   "2025-01-03T10:00:00Z",
							AtWalkStart: true,
							LastCommit:  "bbbb",
							LastSeen:    "2025-02-01T09:00:00Z",
						},
						{
							Lockfile:    "package-lock.json",
							Branch:      "main",
							FirstCommit: "cccc",
							FirstSeen:   "2025-03-01T08:00:00Z",
							Open:        true,
						},
					},
				},
			},
		}
	}

	for _, format := range []string{FormatCycloneDxJSON, FormatCycloneDxXML, FormatSpdxJSON, FormatSpdxTagValue} {
		t.Run(format, func(t *testing.T) {
			in := bom()
			h := New(format)
			buf := bytes.Buffer{}
			require.NoError(t, h.Render(&buf, in))
			out, err := h.Parse(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)
			assertHistoryKept(t, in, out)

			require.Len(t, out.GetHistoricalPackages(), 1)
			intervals := out.GetHistoricalPackages()[0].GetPresenceIntervals()
			require.Len(t, intervals, 2)
			assert.True(t, intervals[1].GetOpen())
			assert.Empty(t, intervals[1].GetLastCommit())
			assert.Empty(t, intervals[1].GetLastSeen())
		})
	}

	// The open interval is written without an end: no lastCommit or lastSeen
	// key, never one with a made-up value.
	var doc struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
	}
	var b strings.Builder
	require.NoError(t, New(FormatCycloneDxJSON).Render(&b, bom()))
	require.NoError(t, json.Unmarshal([]byte(b.String()), &doc))
	var historical []string
	for _, p := range doc.Metadata.Properties {
		if p.Name == propHistoricalPackage {
			historical = append(historical, p.Value)
		}
	}
	require.Len(t, historical, 1)
	assert.Equal(t, `{"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","type":"npm","presenceIntervals":[{"lockfile":"package-lock.json","branch":"main","firstCommit":"aaaa","firstSeen":"2025-01-03T10:00:00Z","atWalkStart":true,"lastCommit":"bbbb","lastSeen":"2025-02-01T09:00:00Z"},{"lockfile":"package-lock.json","branch":"main","firstCommit":"cccc","firstSeen":"2025-03-01T08:00:00Z","open":true}]}`, historical[0])
}

// The properties are written in the namespaced form, one per entry, and an
// empty field is left out of the value rather than written as "".
func TestCycloneDXHistoryPropertyShape(t *testing.T) {
	var doc struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
		Components []struct {
			Name       string                         `json:"name"`
			Version    string                         `json:"version"`
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	var b strings.Builder
	require.NoError(t, New(FormatCycloneDxJSON).Render(&b, historyBom()))
	require.NoError(t, json.Unmarshal([]byte(b.String()), &doc))

	var coverage []string
	for _, p := range doc.Metadata.Properties {
		if p.Name == propHistoryCoverage {
			coverage = append(coverage, p.Value)
		}
	}
	require.Len(t, coverage, 3)
	assert.Equal(t, `{"lockfile":"tools/go.sum","branch":"release"}`, coverage[2])

	var historical []string
	for _, p := range doc.Metadata.Properties {
		if p.Name == propHistoricalPackage {
			historical = append(historical, p.Value)
		}
	}
	require.Len(t, historical, 2)
	assert.Equal(t, `{"name":"lodash","version":"4.17.99","purl":"pkg:npm/lodash@4.17.99","type":"npm","presenceIntervals":[{"lockfile":"package-lock.json","branch":"main","firstCommit":"eeee","firstSeen":"2025-02-01T09:00:00Z","lastCommit":"ffff","lastSeen":"2025-02-03T09:00:00Z"}]}`, historical[0])
	// A historical version is not written as a component, so a consumer that
	// does not know the property never sees it as installed.
	for _, c := range doc.Components {
		assert.NotEqual(t, "event-stream", c.Name)
		assert.NotEqual(t, "4.17.99", c.Version)
	}

	for _, c := range doc.Components {
		var intervals []string
		for _, p := range c.Properties {
			if p.Name == propPackagePresenceInterval {
				intervals = append(intervals, p.Value)
			}
		}
		switch c.Name {
		case "lodash":
			require.Len(t, intervals, 3)
			assert.Equal(t, `{"lockfile":"web/pnpm-lock.yaml","branch":"main","firstCommit":"dddd","firstSeen":"2024-06-01T00:00:00Z","open":true}`, intervals[2])
		default:
			assert.Empty(t, intervals, c.Name)
		}
	}
}

// A BOM that read no history carries no history properties at all.
func TestCycloneDXWithoutHistoryWritesNoHistoryProperties(t *testing.T) {
	bom := historyBom()
	bom.HistoryCoverage = nil
	bom.HistoricalPackages = nil
	for _, p := range bom.Packages {
		p.PresenceIntervals = nil
	}
	var b strings.Builder
	require.NoError(t, New(FormatCycloneDxJSON).Render(&b, bom))
	assert.NotContains(t, b.String(), propHistoryCoverage)
	assert.NotContains(t, b.String(), propPackagePresenceInterval)
	assert.NotContains(t, b.String(), propHistoricalPackage)

	out := roundTrip(t, bom)
	assert.Empty(t, out.GetHistoryCoverage())
	assert.Empty(t, out.GetHistoricalPackages())
	for _, p := range out.GetPackages() {
		assert.Empty(t, p.GetPresenceIntervals(), p.GetName())
	}

	var s strings.Builder
	require.NoError(t, New(FormatSpdxJSON).Render(&s, bom))
	assert.NotContains(t, s.String(), propHistoryCoverage)
	assert.NotContains(t, s.String(), propPackagePresenceInterval)
	assert.NotContains(t, s.String(), propHistoricalPackage)
}

// A value that is not one of ours, or no longer parses, is dropped on its own:
// the rest of the document, and the well-formed entries next to it, still
// read.
func TestCycloneDXIgnoresMalformedHistoryProperties(t *testing.T) {
	doc := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {"type": "application", "name": "repo", "bom-ref": "root:repo"},
    "properties": [
      {"name": "mondoo:sbom:history-coverage", "value": "not json"},
      {"name": "mondoo:sbom:history-coverage", "value": "null"},
      {"name": "mondoo:sbom:history-coverage", "value": "{}"},
      {"name": "mondoo:sbom:history-coverage", "value": "[1,2]"},
      {"name": "mondoo:sbom:history-coverage", "value": "{\"lockfile\":\"a.lock\",\"commits\":\"many\"}"},
      {"name": "mondoo:sbom:history-coverage", "value": "{\"lockfile\":\"a.lock\",\"commits\":-1}"},
      {"name": "mondoo:sbom:history-coverage", "value": "{\"branch\":\"main\",\"commits\":3}"},
      {"name": "mondoo:sbom:history-coverage", "value": "{\"lockfile\":\"go.sum\",\"branch\":\"main\",\"commits\":3,\"future\":true}"}
    ]
  },
  "components": [
    {
      "type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20",
      "properties": [
        {"name": "mondoo:package:presence-interval", "value": ""},
        {"name": "mondoo:package:presence-interval", "value": "{\"lockfile\":"},
        {"name": "mondoo:package:presence-interval", "value": "{\"lockfile\":\"package-lock.json\",\"open\":\"yes\"}"},
        {"name": "mondoo:package:presence-interval", "value": "{\"lockfile\":\"package-lock.json\",\"branch\":\"main\",\"firstCommit\":\"cccc\",\"open\":true}"}
      ]
    }
  ]
}`
	out, err := New(FormatCycloneDxJSON).Parse(strings.NewReader(doc))
	require.NoError(t, err)

	require.Len(t, out.GetHistoryCoverage(), 1)
	assert.True(t, proto.Equal(&HistoryCoverage{Lockfile: "go.sum", Branch: "main", Commits: 3}, out.GetHistoryCoverage()[0]))

	pkg := findPkg(t, out, "lodash")
	assert.Equal(t, "4.17.20", pkg.GetVersion())
	require.Len(t, pkg.GetPresenceIntervals(), 1)
	assert.True(t, proto.Equal(&PresenceInterval{Lockfile: "package-lock.json", Branch: "main", FirstCommit: "cccc", Open: true}, pkg.GetPresenceIntervals()[0]))
}

// The SPDX comments keep their other statements, and a malformed history line
// is dropped the same way.
func TestSPDXHistoryCommentsIgnoreMalformedLines(t *testing.T) {
	assert.Empty(t, historyCoverageFromComment("mondoo:sbom:history-coverage: {oops\nsomething else"))
	got := presenceIntervalsFromComment("mondoo:identity:name: x\nmondoo:package:presence-interval: {\"lockfile\":\"a.lock\",\"open\":true}\nmondoo:package:presence-interval: nope")
	require.Len(t, got, 1)
	assert.True(t, proto.Equal(&PresenceInterval{Lockfile: "a.lock", Open: true}, got[0]))
}

// A historical package value that does not parse, names no package or version,
// or keeps no well-formed interval is dropped on its own; a malformed interval
// inside an otherwise good value is dropped without the package.
func TestHistoricalPackagesIgnoreMalformedValues(t *testing.T) {
	doc := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {"type": "application", "name": "repo", "bom-ref": "root:repo"},
    "properties": [
      {"name": "mondoo:sbom:historical-package", "value": "not json"},
      {"name": "mondoo:sbom:historical-package", "value": "null"},
      {"name": "mondoo:sbom:historical-package", "value": "[1]"},
      {"name": "mondoo:sbom:historical-package", "value": "{\"version\":\"1.0.0\",\"presenceIntervals\":[{\"lockfile\":\"a.lock\"}]}"},
      {"name": "mondoo:sbom:historical-package", "value": "{\"name\":\"a\",\"presenceIntervals\":[{\"lockfile\":\"a.lock\"}]}"},
      {"name": "mondoo:sbom:historical-package", "value": "{\"name\":\"a\",\"version\":\"1.0.0\"}"},
      {"name": "mondoo:sbom:historical-package", "value": "{\"name\":\"a\",\"version\":\"1.0.0\",\"presenceIntervals\":[{\"branch\":\"main\"}]}"},
      {"name": "mondoo:sbom:historical-package", "value": "{\"name\":\"a\",\"version\":\"1.0.0\",\"presenceIntervals\":\"many\"}"},
      {"name": "mondoo:sbom:historical-package", "value": "{\"name\":\"b\",\"version\":\"2.0.0\",\"future\":1,\"presenceIntervals\":[null,{\"branch\":\"x\"},{\"lockfile\":\"b.lock\",\"lastCommit\":\"cccc\"}]}"}
    ]
  },
  "components": [
    {"type": "library", "name": "b", "version": "1.0.0", "purl": "pkg:npm/b@1.0.0"}
  ]
}`
	out, err := New(FormatCycloneDxJSON).Parse(strings.NewReader(doc))
	require.NoError(t, err)

	require.Len(t, out.GetHistoricalPackages(), 1)
	assert.True(t, proto.Equal(&HistoricalPackage{
		Name:              "b",
		Version:           "2.0.0",
		PresenceIntervals: []*PresenceInterval{{Lockfile: "b.lock", LastCommit: "cccc"}},
	}, out.GetHistoricalPackages()[0]))
	require.Len(t, out.GetPackages(), 1)
	assert.Equal(t, "1.0.0", out.GetPackages()[0].GetVersion())

	assert.Empty(t, historicalPackagesFromComment("mondoo:sbom:historical-package: {oops\nsomething else"))
	got := historicalPackagesFromComment("mondoo:sbom:history-coverage: {\"lockfile\":\"a.lock\"}\nmondoo:sbom:historical-package: {\"name\":\"a\",\"version\":\"1\",\"presenceIntervals\":[{\"lockfile\":\"a.lock\"}]}\nmondoo:sbom:historical-package: nope")
	require.Len(t, got, 1)
	assert.Equal(t, "a", got[0].GetName())
}

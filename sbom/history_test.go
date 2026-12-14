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

// The properties are written in the namespaced form, one per entry, and an
// empty field is left out of the value rather than written as "".
func TestCycloneDXHistoryPropertyShape(t *testing.T) {
	var doc struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
		Components []struct {
			Name       string                         `json:"name"`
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
	for _, p := range bom.Packages {
		p.PresenceIntervals = nil
	}
	var b strings.Builder
	require.NoError(t, New(FormatCycloneDxJSON).Render(&b, bom))
	assert.NotContains(t, b.String(), propHistoryCoverage)
	assert.NotContains(t, b.String(), propPackagePresenceInterval)

	out := roundTrip(t, bom)
	assert.Empty(t, out.GetHistoryCoverage())
	for _, p := range out.GetPackages() {
		assert.Empty(t, p.GetPresenceIntervals(), p.GetName())
	}

	var s strings.Builder
	require.NoError(t, New(FormatSpdxJSON).Render(&s, bom))
	assert.NotContains(t, s.String(), propHistoryCoverage)
	assert.NotContains(t, s.String(), propPackagePresenceInterval)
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

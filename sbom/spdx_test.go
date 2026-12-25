// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/sbom"
	"go.mondoo.com/mql/sbom/generator"
)

func TestSpdxOutput(t *testing.T) {
	report, err := generator.LoadReport("./testdata/alpine.json")
	require.NoError(t, err)

	sboms := generator.GenerateBom(report)

	// store bom in different formats
	selectedBom := sboms[0]

	formatHandler := &sbom.Spdx{
		Version: "2.3",
		Format:  sbom.FormatSpdxJSON,
	}

	output := bytes.Buffer{}
	err = formatHandler.Render(&output, selectedBom)
	require.NoError(t, err)

	data := output.String()
	assert.Contains(t, data, "SPDX-2.3")

	// ensure os package is included
	assert.Contains(t, data, "alpine-baselayout")
	assert.Contains(t, data, "cpe:2.3:a:alpine-baselayout:alpine-baselayout:1695795276:aarch64:*:*:*:*:*:*")

	// ensure python package is included
	assert.Contains(t, data, "pip")
	assert.Contains(t, data, "cpe:2.3:a:pip_project:pip:21.2.4:*:*:*:*:*:*:*")
	assert.Contains(t, data, "pkg:pypi/pip@21.2.4")

	// ensure npm package is included
	assert.Contains(t, data, "npm")
	assert.Contains(t, data, "cpe:2.3:a:npm:npm:10.2.4:*:*:*:*:*:*:*")
	assert.Contains(t, data, "pkg:npm/npm@10.2.4")
}

func TestSpdxTagValueDecoder(t *testing.T) {
	f, err := os.Open("testdata/alpine-319.spdx")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxTagValue)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	assert.NotNil(t, sbomReport)
}

func TestSpdxJsonDecoder(t *testing.T) {
	f, err := os.Open("testdata/alpine-319.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	assert.NotNil(t, sbomReport)
	assert.Equal(t, "alpine-3.19.1", sbomReport.Asset.Name)
	assert.Equal(t, "alpine", sbomReport.Asset.Platform.Name)
	assert.Equal(t, "3.19.1", sbomReport.Asset.Platform.Version)
}

func TestSpdxJsonDecoder_GitHub_DependencyGraph(t *testing.T) {
	f, err := os.Open("testdata/vercel_next.js_937412.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	assert.NotNil(t, sbomReport)
	assert.Equal(t, "com.github.vercel/next.js", sbomReport.Asset.Name)
	assert.Equal(t, "spdx", sbomReport.Asset.Platform.Name)
	assert.Equal(t, "SPDX-2.3", sbomReport.Asset.Platform.Version)
}

// A rolling release has no version, so its distro qualifier carries the build
// id, or nothing at all when there is no build either.
func TestSpdxJsonDecoder_RollingRelease(t *testing.T) {
	f, err := os.Open("testdata/arch-rolling.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	require.NotNil(t, sbomReport)
	assert.Equal(t, "arch", sbomReport.Asset.Platform.Name)
	assert.Equal(t, "rolling", sbomReport.Asset.Platform.Version)
	assert.Equal(t, "x86_64", sbomReport.Asset.Platform.Arch)
}

func TestSpdxJsonDecoder_DistroWithoutVersion(t *testing.T) {
	f, err := os.Open("testdata/arch-noversion.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	require.NotNil(t, sbomReport)
	assert.Equal(t, "arch", sbomReport.Asset.Platform.Name)
	assert.Empty(t, sbomReport.Asset.Platform.Version)
}

func TestSpdxJsonDecoder_PurlWithoutDistro(t *testing.T) {
	f, err := os.Open("testdata/purl-without-distro.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	require.NotNil(t, sbomReport)
	// nothing identifies the platform, so the document's own one stands
	assert.Equal(t, "spdx", sbomReport.Asset.Platform.Name)
}

// TestSpdxJsonDecoder_Yocto pins that a Yocto 6.0+ SBOM, which emits pkg:yocto
// purls natively, imports with those purls and their type preserved -- so no
// import-side synthesis is needed for the forward-looking path. The soname-
// renamed library (libcurl4) keeps its name; the vulnerability backend
// reconciles it to the recipe's packages.
func TestSpdxJsonDecoder_Yocto(t *testing.T) {
	f, err := os.Open("testdata/yocto-6.0.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	require.NotNil(t, sbomReport)

	byName := map[string]*sbom.Package{}
	for _, p := range sbomReport.Packages {
		byName[p.Name] = p
	}
	require.Contains(t, byName, "curl")
	require.Contains(t, byName, "libcurl4")
	assert.Equal(t, "pkg:yocto/core/curl@8.7.1", byName["curl"].Purl)
	assert.Equal(t, "yocto", byName["curl"].Type, "the pkg:yocto purl type is preserved on import")
	assert.Equal(t, "pkg:yocto/core/libcurl4@8.7.1", byName["libcurl4"].Purl)
	assert.Equal(t, "yocto", byName["libcurl4"].Type)
}

func TestSpdxJsonDecoder_Alpine_syft(t *testing.T) {
	f, err := os.Open("testdata/alpine-3.19.syft.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	assert.NotNil(t, sbomReport)
	assert.Equal(t, "alpine-3.19.9", sbomReport.Asset.Name)
	assert.Equal(t, "alpine", sbomReport.Asset.Platform.Name)
	assert.Equal(t, "3.19.9", sbomReport.Asset.Platform.Version)
}

// TestSpdxJsonDecoder_DistroNameWithDash pins that a platform name containing a
// dash survives the round trip. The distro qualifier is the platform name and
// version joined with a dash, and the openSUSE family puts dashes in the name
// itself, so splitting on the first dash reported "opensuse-leap-15.6" as name
// "opensuse" version "leap" — both fields wrong.
func TestSpdxJsonDecoder_DistroNameWithDash(t *testing.T) {
	f, err := os.Open("testdata/opensuse-leap.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	require.NotNil(t, sbomReport)
	assert.Equal(t, "opensuse-leap", sbomReport.Asset.Platform.Name)
	assert.Equal(t, "15.6", sbomReport.Asset.Platform.Version)
	assert.Equal(t, "x86_64", sbomReport.Asset.Platform.Arch)
}

// TestSpdxJsonDecoder_YoctoCpeOnly pins the ≤5.x Yocto build path: the SBOM is
// produced by OpenEmbedded's create-spdx, carries CPEs and no purls, and names
// each package by its recipe output (curl, libcurl4). The importer recognizes
// the Yocto origin and synthesizes a pkg:yocto/core/<name>@<version> purl from
// the name -- regardless of the CPE -- so the package can match the Yocto
// advisories, and marks the asset as a Yocto image.
func TestSpdxJsonDecoder_YoctoCpeOnly(t *testing.T) {
	f, err := os.Open("testdata/yocto-5.x.spdx23.json")
	require.NoError(t, err)
	defer f.Close()

	sbomReport, err := sbom.NewSPDX(sbom.FormatSpdxJSON).Parse(f)
	require.NoError(t, err)
	require.NotNil(t, sbomReport)

	byName := map[string]*sbom.Package{}
	for _, p := range sbomReport.Packages {
		byName[p.Name] = p
	}

	// Every installed package gains a pkg:yocto purl from its name, whatever its
	// purpose (install, library) or its (inconsistent) CPE product. libzstd1's
	// CPE product is "zstandard" -- the synthesized purl uses the package name.
	for name, version := range map[string]string{"curl": "8.7.1", "libcurl4": "8.7.1", "libzstd1": "1.5.5"} {
		require.Contains(t, byName, name)
		assert.Equal(t, "pkg:yocto/core/"+name+"@"+version, byName[name].Purl, name)
		assert.Equal(t, "yocto", byName[name].Type, name)
		// The CPEs are kept alongside the synthesized purl.
		assert.NotEmpty(t, byName[name].Cpes, name)
	}

	require.NotNil(t, sbomReport.Asset)
	require.NotNil(t, sbomReport.Asset.Platform)
	assert.Equal(t, "yocto", sbomReport.Asset.Platform.Name)
}

// TestSpdxDescribesItsSubject: every document this
// writer produced had no DESCRIBES relationship, and packages without a
// download location had an empty downloadLocation; SPDX 2.3 requires both
// (§6.1, §7.7).
func TestSpdxDescribesItsSubject(t *testing.T) {
	in := &sbom.Sbom{
		Asset: &sbom.Asset{Name: "app", Platform: &sbom.Platform{Name: "filesystem"}},
		Packages: []*sbom.Package{
			{Name: "app", Version: "1.0.0", Purl: "pkg:npm/app@1.0.0", Type: "npm"},
			{Name: "left-pad", Version: "1.3.0", Purl: "pkg:npm/left-pad@1.3.0", Type: "npm"},
			{Name: "jest", Version: "29.0.0", Purl: "pkg:npm/jest@29.0.0", Type: "npm"},
		},
		Dependencies: []*sbom.Dependency{{Ref: "pkg:npm/app@1.0.0", DependencyRefs: []string{"pkg:npm/left-pad@1.3.0"}}},
	}
	var buf bytes.Buffer
	require.NoError(t, sbom.NewSPDX(sbom.FormatSpdxJSON).Render(&buf, in))
	var doc struct {
		Packages []struct {
			ID       string `json:"SPDXID"`
			Name     string `json:"name"`
			Download string `json:"downloadLocation"`
			Purpose  string `json:"primaryPackagePurpose"`
		} `json:"packages"`
		Relationships []struct {
			A    string `json:"spdxElementId"`
			B    string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))

	ids := map[string]string{}
	for _, p := range doc.Packages {
		ids[p.Name+"/"+p.Purpose] = p.ID
		assert.Equal(t, "NOASSERTION", p.Download, "downloadLocation of %s", p.Name)
	}
	root, ok := ids["app/APPLICATION"]
	require.True(t, ok, "the subject is a package with purpose APPLICATION")

	describes, fromRoot := 0, map[string]bool{}
	for _, r := range doc.Relationships {
		switch {
		case r.Type == "DESCRIBES":
			describes++
			assert.Equal(t, "SPDXRef-DOCUMENT", r.A)
			assert.Equal(t, root, r.B)
		case r.Type == "DEPENDS_ON" && r.A == root:
			fromRoot[r.B] = true
		}
	}
	assert.Equal(t, 1, describes)
	// app and jest have no inbound edge, left-pad has one from app.
	assert.True(t, fromRoot[ids["app/"]])
	assert.True(t, fromRoot[ids["jest/"]])
	assert.False(t, fromRoot[ids["left-pad/"]])

	// Reading it back does not turn the subject into a package.
	out, err := sbom.NewSPDX(sbom.FormatSpdxJSON).Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	assert.Len(t, out.Packages, 3)
}

// TestSpdxReachesACycle: a and b depend on each other and nothing else depends
// on either, so neither lacks an inbound edge. The first in document order is
// linked from the subject, which reaches the other through the cycle.
// Synthetic: no scanned target showed such a cycle.
func TestSpdxReachesACycle(t *testing.T) {
	in := &sbom.Sbom{
		Asset: &sbom.Asset{Name: "app", Platform: &sbom.Platform{Name: "filesystem"}},
		Packages: []*sbom.Package{
			{Name: "a", Version: "1.0.0", Purl: "pkg:npm/a@1.0.0", Type: "npm"},
			{Name: "b", Version: "1.0.0", Purl: "pkg:npm/b@1.0.0", Type: "npm"},
		},
		Dependencies: []*sbom.Dependency{
			{Ref: "pkg:npm/a@1.0.0", DependencyRefs: []string{"pkg:npm/b@1.0.0"}},
			{Ref: "pkg:npm/b@1.0.0", DependencyRefs: []string{"pkg:npm/a@1.0.0"}},
		},
	}
	var buf bytes.Buffer
	require.NoError(t, sbom.NewSPDX(sbom.FormatSpdxJSON).Render(&buf, in))
	var doc struct {
		Packages []struct {
			ID   string `json:"SPDXID"`
			Name string `json:"name"`
		} `json:"packages"`
		Relationships []struct {
			A    string `json:"spdxElementId"`
			B    string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))

	var root string
	edges := map[string][]string{}
	for _, r := range doc.Relationships {
		switch r.Type {
		case "DESCRIBES":
			root = r.B
		case "DEPENDS_ON":
			edges[r.A] = append(edges[r.A], r.B)
		}
	}
	require.NotEmpty(t, root)
	reached := map[string]bool{}
	queue := []string{root}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if reached[id] {
			continue
		}
		reached[id] = true
		queue = append(queue, edges[id]...)
	}
	for _, p := range doc.Packages {
		assert.True(t, reached[p.ID], "%s is not reachable from the described element", p.Name)
	}
	assert.Len(t, edges[root], 1, "one edge from the subject enters the cycle")
}

// TestSpdxDecoderSkipsTheDescribedSubject reads trivy's description of a
// source tree. The described element is the directory itself, named ".", with
// no purl; importing it added a package called "." to every such document.
func TestSpdxDecoderSkipsTheDescribedSubject(t *testing.T) {
	// Measured: trivy 0.77.0 `fs --format spdx-json` of gohugoio/hugo,
	// 2026-12-10, reduced to the described root, the go.mod application, the
	// hugo module and one of its dependencies.
	for _, parser := range []sbom.Decoder{sbom.NewSPDX(sbom.FormatSpdxJSON), sbom.NewProtobom()} {
		f, err := os.Open("testdata/hugo-trivy.spdx.json")
		require.NoError(t, err)
		out, err := parser.Parse(f)
		f.Close()
		require.NoError(t, err)

		names := []string{}
		for _, p := range out.Packages {
			names = append(names, p.Name)
		}
		assert.NotContains(t, names, ".")
		assert.Contains(t, names, "github.com/gohugoio/hugo")
		assert.Contains(t, names, "golang.org/x/xerrors")
	}
}

// TestSpdxJsonDecoder_Alpine_trivy pins that the package Trivy marks as the
// operating system names the platform. Trivy's Alpine purls carry only the
// version in the distro qualifier (`distro=3.25.0`), which on its own read as
// a platform named "3.25.0" with no family.
//
// Measured: trivy 0.77.0 `image --format spdx-json alpine:3` (linux/arm64),
// 2026-12-12, trimmed to a few packages.
func TestSpdxJsonDecoder_Alpine_trivy(t *testing.T) {
	f, err := os.Open("testdata/alpine-3.25.trivy.spdx.json")
	require.NoError(t, err)

	decoder := sbom.NewSPDX(sbom.FormatSpdxJSON)

	sbomReport, err := decoder.Parse(f)
	require.NoError(t, err)
	require.NotNil(t, sbomReport)
	assert.Equal(t, "alpine-3.25.0", sbomReport.Asset.Name)
	assert.Equal(t, "alpine", sbomReport.Asset.Platform.Name)
	assert.Equal(t, "3.25.0", sbomReport.Asset.Platform.Version)
	assert.Equal(t, "aarch64", sbomReport.Asset.Platform.Arch)
	assert.Equal(t, []string{"linux", "unix", "os"}, sbomReport.Asset.Platform.Family)
}

// osPackageSpdx is an SPDX 2.3 JSON document with an operating-system package
// and one installed package whose purl is given.
func osPackageSpdx(osName, osVersion, purl string) string {
	return `{
  "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
  "name": "registry.example.com/app:1.0",
  "documentNamespace": "https://example.com/spdx/os-package",
  "creationInfo": {"created": "2026-12-12T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {"SPDXID": "SPDXRef-OS", "name": "` + osName + `", "versionInfo": "` + osVersion + `",
     "downloadLocation": "NONE", "primaryPackagePurpose": "OPERATING-SYSTEM"},
    {"SPDXID": "SPDXRef-P1", "name": "pkg", "versionInfo": "1.0", "downloadLocation": "NONE",
     "primaryPackagePurpose": "LIBRARY",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
       "referenceLocator": "` + purl + `"}]}
  ]
}`
}

// TestSpdxJsonDecoder_OSPackageAndDistro covers documents that name the
// platform both ways. Synthetic: in the shape Trivy writes for Debian (an
// operating-system package and a `distro=<name>-<version>` qualifier); no
// target showed the two disagree.
func TestSpdxJsonDecoder_OSPackageAndDistro(t *testing.T) {
	parse := func(t *testing.T, doc string) *sbom.Sbom {
		t.Helper()
		out, err := sbom.NewSPDX(sbom.FormatSpdxJSON).Parse(strings.NewReader(doc))
		require.NoError(t, err)
		require.NotNil(t, out.Asset.Platform)
		return out
	}

	t.Run("they agree", func(t *testing.T) {
		out := parse(t, osPackageSpdx("debian", "13.8", "pkg:deb/debian/pkg@1.0?arch=amd64&distro=debian-13.8"))
		assert.Equal(t, "debian-13.8", out.Asset.Name)
		assert.Equal(t, "debian", out.Asset.Platform.Name)
		assert.Equal(t, "13.8", out.Asset.Platform.Version)
		assert.Equal(t, "amd64", out.Asset.Platform.Arch)
	})

	t.Run("the operating-system package wins", func(t *testing.T) {
		out := parse(t, osPackageSpdx("debian", "13.8", "pkg:deb/debian/pkg@1.0?arch=amd64&distro=debian-12"))
		assert.Equal(t, "debian-13.8", out.Asset.Name)
		assert.Equal(t, "debian", out.Asset.Platform.Name)
		assert.Equal(t, "13.8", out.Asset.Platform.Version)
	})

	t.Run("no distro qualifier", func(t *testing.T) {
		out := parse(t, osPackageSpdx("alpine", "3.25.0", "pkg:apk/alpine/pkg@1.0?arch=x86_64"))
		// The document's name stays the asset's name; the platform and its
		// arch still come from the operating-system package and the purls.
		assert.Equal(t, "registry.example.com/app:1.0", out.Asset.Name)
		assert.Equal(t, "alpine", out.Asset.Platform.Name)
		assert.Equal(t, "3.25.0", out.Asset.Platform.Version)
		assert.Equal(t, "x86_64", out.Asset.Platform.Arch)
	})
}

// Synthetic: identity evidence as an import can leave it, with no technique
// or no score. SPDX states it in the package comment without inventing
// either: no "by ... from" without a technique, and no confidence of 0 for
// a score nobody attached.
func TestSpdxIdentityCommentWithoutTechniqueOrScore(t *testing.T) {
	in := &sbom.Sbom{
		Asset: &sbom.Asset{Name: "app", Platform: &sbom.Platform{Name: "filesystem"}},
		Packages: []*sbom.Package{{
			Name: "left-pad", Version: "1.3.0", Purl: "pkg:npm/left-pad@1.3.0", Type: "npm",
			IdentityEvidence: []*sbom.IdentityEvidence{
				{Field: "name", ConcludedValue: "left-pad", Confidence: 0.8},
				{Field: "version", ConcludedValue: "1.3.0", Technique: "filename", Value: "left-pad-1.3.0.tgz"},
			},
		}},
	}
	var buf bytes.Buffer
	require.NoError(t, sbom.NewSPDX(sbom.FormatSpdxJSON).Render(&buf, in))
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Comment string `json:"comment"`
		} `json:"packages"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
	var comment string
	for _, p := range doc.Packages {
		if p.Name == "left-pad" {
			comment = p.Comment
		}
	}
	assert.Equal(t, "mondoo:identity:name: left-pad (confidence 0.8)\n"+
		"mondoo:identity:version: 1.3.0 by filename from left-pad-1.3.0.tgz", comment)
}

// Synthetic: null list entries; no generator is known to write them.
func TestSpdxJsonDecoder_NullEntries(t *testing.T) {
	parse := func(packages string) (*sbom.Sbom, error) {
		doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"d","creationInfo":{"creators":["Tool: t"],"created":"2026-01-01T00:00:00Z"},"packages":` + packages + `}`
		return (&sbom.Spdx{Format: sbom.FormatSpdxJSON}).Parse(strings.NewReader(doc))
	}

	bom, err := parse(`[{"name":"p","SPDXID":"SPDXRef-p","versionInfo":"1","externalRefs":[null]}]`)
	require.NoError(t, err)
	require.Len(t, bom.Packages, 1)
	assert.Equal(t, "p", bom.Packages[0].Name)

	_, err = parse(`[null]`)
	assert.Error(t, err)
}

func TestSpdxWritesOneNuGetPackageForEveryCasingOfItsId(t *testing.T) {
	// Measured: aspnetcore references one NuGet package as Verify.Xunit in
	// eng/tools/DependabotDiscovery/DependabotDiscovery.csproj and as
	// Verify.XUnit in src/Http/Http.Extensions/test/*.csproj; NuGet ids are
	// case insensitive, so that is one package.
	bom := &sbom.Sbom{
		Generator: &sbom.Generator{Name: "test", Version: "1", Vendor: "Mondoo"},
		Asset:     &sbom.Asset{Name: "solution", Platform: &sbom.Platform{}},
		Packages: []*sbom.Package{
			{Name: "app", Version: "1.0.0", Type: "nuget", Purl: "pkg:nuget/App@1.0.0"},
			{Name: "Verify.Xunit", Version: "31.0.0", Type: "nuget", Purl: "pkg:nuget/Verify.Xunit@31.0.0"},
			{Name: "Verify.XUnit", Version: "31.0.0", Type: "nuget", Purl: "pkg:nuget/Verify.XUnit@31.0.0"},
			// Synthetic: npm names are case sensitive, so these stay two packages.
			{Name: "JSONStream", Version: "1.3.5", Type: "npm", Purl: "pkg:npm/JSONStream@1.3.5"},
			{Name: "jsonstream", Version: "1.3.5", Type: "npm", Purl: "pkg:npm/jsonstream@1.3.5"},
		},
		Dependencies: []*sbom.Dependency{
			// Synthetic: an edge to each spelling reaches the one package, once.
			{Ref: "pkg:nuget/App@1.0.0", DependencyRefs: []string{"pkg:nuget/Verify.Xunit@31.0.0", "pkg:nuget/Verify.XUnit@31.0.0"}},
		},
	}
	out := bytes.Buffer{}
	require.NoError(t, sbom.NewSPDX(sbom.FormatSpdxJSON).Render(&out, bom))

	var doc struct {
		Packages []struct {
			Name string `json:"name"`
		} `json:"packages"`
		Relationships []struct {
			From string `json:"spdxElementId"`
			To   string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &doc))
	var names []string
	for _, p := range doc.Packages {
		names = append(names, p.Name)
	}
	assert.ElementsMatch(t, []string{"solution", "app", "Verify.Xunit", "JSONStream", "jsonstream"}, names)

	var fromApp []string
	for _, r := range doc.Relationships {
		if r.Type == "DEPENDS_ON" && strings.HasPrefix(r.From, "SPDXRef-Package-nuget-app-") {
			fromApp = append(fromApp, r.To)
		}
	}
	require.Len(t, fromApp, 1)
	assert.True(t, strings.HasPrefix(fromApp[0], "SPDXRef-Package-nuget-Verify.Xunit-"), fromApp[0])
}

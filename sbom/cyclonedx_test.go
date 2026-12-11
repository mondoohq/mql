// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/sbom"
	"go.mondoo.com/mql/sbom/generator"
)

func TestCycloneDxOutput(t *testing.T) {
	report, err := generator.LoadReport("./testdata/alpine.json")
	require.NoError(t, err)

	sboms := generator.GenerateBom(report)

	// store bom in different formats
	selectedBom := sboms[0]

	exporter := sbom.New(sbom.FormatCycloneDxJSON)
	exporter.ApplyOptions(sbom.WithCPE(), sbom.WithEvidence())

	output := bytes.Buffer{}
	err = exporter.Render(&output, selectedBom)
	require.NoError(t, err)
	data := output.String()

	// os.WriteFile("./testdata/bom_cyclone.json", output.Bytes(), 0700)
	assert.Contains(t, data, "cyclonedx")

	// ensure os package is included
	assert.Contains(t, data, "alpine-baselayout")
	assert.Contains(t, data, "cpe:2.3:a:alpine-baselayout:alpine-baselayout:1695795276:aarch64:*:*:*:*:*:*")
	// check that package files are included
	assert.Contains(t, data, "etc/profile.d/color_prompt.sh.disabled")

	// ensure python package is included
	assert.Contains(t, data, "pip")
	assert.Contains(t, data, "cpe:2.3:a:pip_project:pip:21.2.4:*:*:*:*:*:*:*")
	assert.Contains(t, data, "pkg:pypi/pip@21.2.4")

	// ensure npm package is included
	assert.Contains(t, data, "npm")
	assert.Contains(t, data, "cpe:2.3:a:npm:npm:10.2.4:*:*:*:*:*:*:*")
	assert.Contains(t, data, "pkg:npm/npm@10.2.4")
}

func TestCycloneDxJsonDecoding(t *testing.T) {
	t.Run("alpine 3.19", func(t *testing.T) {
		f, err := os.Open("./testdata/alpine-319.cyclone.json")
		require.NoError(t, err)

		formatHandler := &sbom.CycloneDX{
			Format: cyclonedx.BOMFileFormatJSON,
		}

		bom, err := formatHandler.Parse(f)
		require.NoError(t, err)
		assert.NotNil(t, bom)
		assert.Equal(t, "alpine:3.19", bom.Asset.Name)
		assert.Equal(t, "alpine", bom.Asset.Platform.Name)
		assert.Equal(t, "3.19.1", bom.Asset.Platform.Version)
		// FIXME: support the bomRef property
		// assert.Equal(t, "//platformid.api.mondoo.app/runtime/docker/images/alpine:3.19", bom.Asset.PlatformIds[0])
	})

	t.Run("ubuntu 20.04 container", func(t *testing.T) {
		f, err := os.Open("./testdata/ubuntu-20.04-cyclonedx.json")
		require.NoError(t, err)

		formatHandler := &sbom.CycloneDX{
			Format: cyclonedx.BOMFileFormatJSON,
		}

		bom, err := formatHandler.Parse(f)
		require.NoError(t, err)
		assert.NotNil(t, bom)

		// verify we have the right asset and platform information.
		assert.Equal(t, "ubuntu", bom.Asset.Platform.Name)
		assert.Equal(t, "20.04", bom.Asset.Platform.Version)
		assert.Equal(t, []string{"debian", "linux", "unix", "os"}, bom.Asset.Platform.Family)
		assert.Equal(t, "Ubuntu 20.04.6 LTS", bom.Asset.Platform.Title)
		// this is the bom-ref
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/docker/images/e3cf4bf83104fade"}, bom.Asset.PlatformIds)
		// 1 library components + 1 os component
		assert.Len(t, bom.Packages, 2)

		// verify the generator is correct
		assert.Equal(t, "syft", bom.Generator.Name)
		assert.Equal(t, "1.38.2", bom.Generator.Version)
		assert.Equal(t, "anchore", bom.Generator.Vendor)
	})

	t.Run("ubuntu 22.04 container", func(t *testing.T) {
		f, err := os.Open("./testdata/ubuntu-22.04-cyclonedx.json")
		require.NoError(t, err)

		formatHandler := &sbom.CycloneDX{
			Format: cyclonedx.BOMFileFormatJSON,
		}

		bom, err := formatHandler.Parse(f)
		require.NoError(t, err)
		assert.NotNil(t, bom)

		// verify we have the right asset and platform information.
		assert.Equal(t, "ubuntu", bom.Asset.Platform.Name)
		assert.Equal(t, "22.04", bom.Asset.Platform.Version)
		assert.Equal(t, []string{"debian", "linux", "unix", "os"}, bom.Asset.Platform.Family)
		assert.Equal(t, "Ubuntu 22.04.5 LTS", bom.Asset.Platform.Title)
		// this is the bom-ref
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/docker/images/2e194621f3c81dfe"}, bom.Asset.PlatformIds)
		// 1 library components + 1 os component
		assert.Len(t, bom.Packages, 2)

		// verify the generator is correct
		assert.Equal(t, "syft", bom.Generator.Name)
		assert.Equal(t, "1.38.2", bom.Generator.Version)
		assert.Equal(t, "anchore", bom.Generator.Vendor)
	})
}

func TestCycloneDxXmlDecoding(t *testing.T) {
	f, err := os.Open("./testdata/alpine-319.cyclone.xml")
	require.NoError(t, err)

	formatHandler := &sbom.CycloneDX{
		Format: cyclonedx.BOMFileFormatXML,
	}

	bom, err := formatHandler.Parse(f)
	require.NoError(t, err)
	assert.NotNil(t, bom)
}

// syft dir:./next.js --source-name next.js_v15.4.1 -o cyclonedx-json > nextjs_v15_4_1.cyclonedx.json
func TestCycloneDxJsonDecoding_repo(t *testing.T) {
	f, err := os.Open("./testdata/nextjs_v15_4_1.cyclonedx.json")
	require.NoError(t, err)

	formatHandler := &sbom.CycloneDX{
		Format: cyclonedx.BOMFileFormatJSON,
	}

	bom, err := formatHandler.Parse(f)
	require.NoError(t, err)
	assert.NotNil(t, bom)
	assert.Equal(t, "next.js_v15.4.1", bom.Asset.Name)
	assert.Equal(t, "cyclonedx", bom.Asset.Platform.Name)
	assert.Equal(t, "1.6", bom.Asset.Platform.Version)
	assert.Equal(t, "CycloneDX", bom.Asset.Platform.Title)
}

func TestCycloneDxJsonDecoding_Alpine_syft(t *testing.T) {
	f, err := os.Open("./testdata/alpine-3.19.cyclonedx.syft.json")
	require.NoError(t, err)

	formatHandler := &sbom.CycloneDX{
		Format: cyclonedx.BOMFileFormatJSON,
	}

	bom, err := formatHandler.Parse(f)
	require.NoError(t, err)
	assert.NotNil(t, bom)
	assert.Equal(t, "alpine", bom.Asset.Name)
	assert.Equal(t, "alpine", bom.Asset.Platform.Name)
	assert.Equal(t, "3.19.9", bom.Asset.Platform.Version)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/docker/images/cd03a8ea6f29f815", bom.Asset.PlatformIds[0])
}

// TestCycloneDXRoundTripPreservesDependencyGraph pins the edge graph across a
// render/parse cycle.
//
// The renderer always wrote `dependencies`/`dependsOn`; the reader discarded
// it, so Parse returned an Sbom with no edges at all and the round-trip was
// silently lossy in the one field that distinguishes a transitive dependency
// something reaches from one nothing reaches.
// TestCycloneDxJsonDecoding_CentosStreamFamily covers the ingest fallback for a
// document written by another tool, which carries no mondoo:platform:* property
// for the reader to take the family from. The platform name is then the only
// thing left to derive it from, and CentOS Stream is named in full there rather
// than as centos.
//
// The expected chain is spelled out rather than read back from osFamilies: an
// expectation taken from the same map the implementation reads agrees with it
// by construction and cannot fail.
func TestCycloneDxJsonDecoding_CentosStreamFamily(t *testing.T) {
	doc := `{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.5",
	  "version": 1,
	  "metadata": {
	    "component": {
	      "type": "operating-system",
	      "name": "centos-stream",
	      "version": "9",
	      "description": "CentOS Stream 9"
	    }
	  },
	  "components": [
	    {
	      "type": "operating-system",
	      "name": "centos-stream",
	      "version": "9",
	      "description": "CentOS Stream 9"
	    }
	  ]
	}`

	formatHandler := &sbom.CycloneDX{Format: cyclonedx.BOMFileFormatJSON}
	bom, err := formatHandler.Parse(bytes.NewReader([]byte(doc)))
	require.NoError(t, err)
	require.NotNil(t, bom)

	assert.Equal(t, "centos-stream", bom.Asset.Platform.Name)
	assert.Equal(t, "9", bom.Asset.Platform.Version)
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, bom.Asset.Platform.Family)
}

// TestCycloneDxJsonDecoding_TrivyRedHat covers a Trivy SBOM of a Red Hat UBI 8
// image. Trivy names the OS "redhat", which is also mql's name for it, but the
// reader's fallback only knew "rhel", so the platform came back with no family.
// The SBOM query pack is filtered on asset.family.contains("unix"), so it then
// collected no packages and the image got no vulnerability analysis at all.
//
// Measured: Trivy 0.77.0, CycloneDX 1.7, Red Hat UBI 8.10 image. The image
// name, digests, ids and timestamp are placeholders; the OS and package rows
// are as Trivy writes them.
func TestCycloneDxJsonDecoding_TrivyRedHat(t *testing.T) {
	f, err := os.Open("./testdata/trivy-ubi8-cyclonedx.json")
	require.NoError(t, err)
	defer f.Close()

	bom, err := sbom.NewCycloneDX(sbom.FormatCycloneDxJSON).Parse(f)
	require.NoError(t, err)
	require.NotNil(t, bom)

	assert.Equal(t, "redhat", bom.Asset.Platform.Name)
	assert.Equal(t, "8.10", bom.Asset.Platform.Version)
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, bom.Asset.Platform.Family)
	assert.Equal(t, "trivy", bom.Generator.Name)

	purls := []string{}
	for _, pkg := range bom.Packages {
		if pkg.Purl != "" {
			purls = append(purls, pkg.Purl)
		}
	}
	assert.Equal(t, []string{
		"pkg:rpm/redhat/glibc@2.28-251.el8_10.25?arch=x86_64&distro=redhat-8.10",
		"pkg:rpm/redhat/openssl-libs@1.1.1k-14.el8_6?arch=x86_64&distro=redhat-8.10&epoch=1",
	}, purls)
}

func TestCycloneDXRoundTripPreservesDependencyGraph(t *testing.T) {
	in := &sbom.Sbom{
		Asset: &sbom.Asset{Name: "app", Platform: &sbom.Platform{Name: "alpine", Version: "3.19"}},
		Packages: []*sbom.Package{
			{Name: "a", Version: "1", Purl: "pkg:maven/g/a@1", Type: "maven"},
			{Name: "b", Version: "2", Purl: "pkg:maven/g/b@2", Type: "maven"},
		},
		Dependencies: []*sbom.Dependency{
			{Ref: "pkg:maven/g/a@1", DependencyRefs: []string{"pkg:maven/g/b@2"}},
		},
	}

	var buf bytes.Buffer
	cdx := sbom.NewCycloneDX("json")
	require.NoError(t, cdx.Render(&buf, in))

	out, err := cdx.Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)

	require.Len(t, out.Dependencies, 1, "the edge graph must survive the round-trip")
	assert.Equal(t, "pkg:maven/g/a@1", out.Dependencies[0].Ref)
	assert.Equal(t, []string{"pkg:maven/g/b@2"}, out.Dependencies[0].DependencyRefs)
}

// TestCycloneDXImportDropsSelfAndEmptyEdges — a self-edge is a no-op that
// invites a consumer's traversal to loop, and an entry with no targets states
// the ABSENCE of edges rather than an edge.
func TestCycloneDXImportDropsSelfAndEmptyEdges(t *testing.T) {
	doc := `{
      "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
      "metadata": {"component": {"bom-ref": "root:app", "type": "application", "name": "app"}},
      "components": [
        {"bom-ref": "pkg:maven/g/a@1", "type": "library", "name": "a", "version": "1", "purl": "pkg:maven/g/a@1"},
        {"bom-ref": "pkg:maven/g/b@2", "type": "library", "name": "b", "version": "2", "purl": "pkg:maven/g/b@2"}
      ],
      "dependencies": [
        {"ref": "pkg:maven/g/a@1", "dependsOn": ["pkg:maven/g/a@1", "pkg:maven/g/b@2"]},
        {"ref": "pkg:maven/g/b@2", "dependsOn": []}
      ]
    }`

	out, err := sbom.NewCycloneDX("json").Parse(bytes.NewReader([]byte(doc)))
	require.NoError(t, err)

	require.Len(t, out.Dependencies, 1, "the targetless entry must not become an edge")
	assert.Equal(t, []string{"pkg:maven/g/b@2"}, out.Dependencies[0].DependencyRefs,
		"the self-edge must be dropped")
}

// TestCycloneDXRootTypeFollowsTheSubject: the root
// was hardcoded to `device`, which CycloneDX defines as hardware, for every
// subject including a source tree.
func TestCycloneDXRootTypeFollowsTheSubject(t *testing.T) {
	render := func(asset *sbom.Asset) string {
		var buf bytes.Buffer
		require.NoError(t, sbom.NewCycloneDX("json").Render(&buf, &sbom.Sbom{Asset: asset}))
		var doc struct {
			Metadata struct {
				Component struct {
					Type string `json:"type"`
				} `json:"component"`
			} `json:"metadata"`
		}
		require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
		return doc.Metadata.Component.Type
	}
	// Measured: the asset xgrep c65a59ed builds for a source tree.
	assert.Equal(t, "application", render(&sbom.Asset{Name: "hugo", Platform: &sbom.Platform{Name: "filesystem"}}))
	// Synthetic: a host scan.
	assert.Equal(t, "operating-system", render(&sbom.Asset{Name: "web-1",
		Platform: &sbom.Platform{Name: "ubuntu", Version: "24.04", Family: []string{"debian", "linux", "unix", "os"}}}))
	// Synthetic: an image.
	assert.Equal(t, "container", render(&sbom.Asset{Name: "alpine:3.19",
		PlatformIds: []string{"//platformid.api.mondoo.app/runtime/docker/images/sha256:abc"},
		Platform:    &sbom.Platform{Name: "alpine", Family: []string{"alpine", "linux"}}}))
}

// TestCycloneDXCarriesAVersionRange: a declared range
// and whether the version is its floor survive a round trip, and the range is
// never written as the component's version.
func TestCycloneDXCarriesAVersionRange(t *testing.T) {
	floor := true
	in := &sbom.Sbom{
		Asset: &sbom.Asset{Name: "app"},
		Packages: []*sbom.Package{
			// Synthetic: a manifest declaration with no lockfile.
			{Name: "debug", Version: "4.3.4", Purl: "pkg:npm/debug@4.3.4", Type: "npm",
				VersionRange: "^4.3.4", VersionIsFloor: &floor},
			// Synthetic: a resolved version states neither.
			{Name: "ms", Version: "2.1.3", Purl: "pkg:npm/ms@2.1.3", Type: "npm"},
		},
	}
	var buf bytes.Buffer
	cdx := sbom.NewCycloneDX("json")
	require.NoError(t, cdx.Render(&buf, in))
	assert.NotContains(t, buf.String(), `"version": "^4.3.4"`)

	out, err := cdx.Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	byName := map[string]*sbom.Package{}
	for _, p := range out.Packages {
		byName[p.Name] = p
	}
	require.Contains(t, byName, "debug")
	assert.Equal(t, "^4.3.4", byName["debug"].VersionRange)
	require.NotNil(t, byName["debug"].VersionIsFloor)
	assert.True(t, *byName["debug"].VersionIsFloor)
	require.Contains(t, byName, "ms")
	assert.Empty(t, byName["ms"].VersionRange)
	assert.Nil(t, byName["ms"].VersionIsFloor, "absent means resolved, not false")
}

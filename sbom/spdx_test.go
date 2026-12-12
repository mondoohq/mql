// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom_test

import (
	"bytes"
	"os"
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

// TestSpdxJsonDecoder_Alpine_trivy pins that the package Trivy marks as the
// operating system names the platform. Trivy's Alpine purls carry only the
// version in the distro qualifier (`distro=3.25.0`), which on its own read as
// a platform named "3.25.0" with no family.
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

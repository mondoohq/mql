// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// versionRangeBom holds a manifest declaration with no lockfile, whose version
// is the floor of its range, a range whose version was resolved, and a package
// that states neither.
func versionRangeBom() *Sbom {
	floor, resolved := true, false
	return &Sbom{
		Asset: &Asset{Name: "app", Platform: &Platform{Name: "filesystem"}},
		Packages: []*Package{
			{Name: "debug", Version: "4.3.4", Purl: "pkg:npm/debug@4.3.4", Type: "npm",
				VersionRange: "^4.3.4", VersionIsFloor: &floor},
			{Name: "express", Version: "4.21.2", Purl: "pkg:npm/express@4.21.2", Type: "npm",
				VersionRange: "~4.21.0", VersionIsFloor: &resolved},
			{Name: "ms", Version: "2.1.3", Purl: "pkg:npm/ms@2.1.3", Type: "npm"},
		},
	}
}

func assertVersionRangesRestored(t *testing.T, out *Sbom) {
	t.Helper()
	debug := findPkg(t, out, "debug")
	assert.Equal(t, "4.3.4", debug.Version, "the range is never the version")
	assert.Equal(t, "^4.3.4", debug.VersionRange)
	require.NotNil(t, debug.VersionIsFloor)
	assert.True(t, *debug.VersionIsFloor)

	express := findPkg(t, out, "express")
	assert.Equal(t, "~4.21.0", express.VersionRange)
	require.NotNil(t, express.VersionIsFloor, "an explicit false is kept")
	assert.False(t, *express.VersionIsFloor)

	ms := findPkg(t, out, "ms")
	assert.Empty(t, ms.VersionRange)
	assert.Nil(t, ms.VersionIsFloor, "absent means resolved, not false")
}

func TestCycloneDXCarriesAVersionRange(t *testing.T) {
	for _, format := range []string{FormatCycloneDxJSON, FormatCycloneDxXML} {
		t.Run(format, func(t *testing.T) {
			h := New(format)
			var buf bytes.Buffer
			require.NoError(t, h.Render(&buf, versionRangeBom()))
			assert.Contains(t, buf.String(), propPackageVersionRange)
			assert.NotContains(t, buf.String(), `"version": "^4.3.4"`)
			assert.NotContains(t, buf.String(), `<version>^4.3.4</version>`)

			out, err := h.Parse(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)
			assertVersionRangesRestored(t, out)
		})
	}
}

func TestSpdxCarriesAVersionRange(t *testing.T) {
	for _, format := range []string{FormatSpdxJSON, FormatSpdxTagValue} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			require.NoError(t, NewSPDX(format).Render(&buf, versionRangeBom()))
			assert.Contains(t, buf.String(), "mondoo:package:version-range: ^4.3.4")
			assert.Contains(t, buf.String(), "mondoo:package:version-is-floor: true")

			out, err := NewSPDX(format).Parse(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)
			assertVersionRangesRestored(t, out)
		})
	}
}

func TestSpdxCarriesAVersionRangeThroughProtobom(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, NewSPDX(FormatSpdxJSON).Render(&buf, versionRangeBom()))
	out, err := NewProtobom().Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	assertVersionRangesRestored(t, out)
}

// A package that states neither field writes neither, in any format.
func TestAbsentVersionRangeWritesNothing(t *testing.T) {
	bom := versionRangeBom()
	bom.Packages = bom.Packages[2:]
	for _, format := range []string{FormatCycloneDxJSON, FormatCycloneDxXML, FormatSpdxJSON, FormatSpdxTagValue} {
		var buf bytes.Buffer
		require.NoError(t, New(format).Render(&buf, bom), format)
		assert.NotContains(t, buf.String(), "version-range", format)
		assert.NotContains(t, buf.String(), "version-is-floor", format)
	}
	assert.Nil(t, packageProperties(bom.Packages[0]))
	assert.Empty(t, spdxPackageComment(bom.Packages[0], true))
}

// A floor flag that is not a boolean is ignored rather than read as false.
func TestMalformedVersionIsFloorIsIgnored(t *testing.T) {
	pkg := &Package{}
	applyPackageProperties(pkg, &[]cyclonedx.Property{
		{Name: propPackageVersionRange, Value: ">=1.2 <2"},
		{Name: propPackageVersionIsFloor, Value: "maybe"},
	})
	assert.Equal(t, ">=1.2 <2", pkg.VersionRange)
	assert.Nil(t, pkg.VersionIsFloor)

	pkg = &Package{}
	readVersionRangeComment(pkg, "mondoo:identity:version: 1.2\n"+
		"mondoo:package:version-range: >=1.2 <2\n"+
		"mondoo:package:version-is-floor: maybe\n"+
		"not a statement")
	assert.Equal(t, ">=1.2 <2", pkg.VersionRange)
	assert.Nil(t, pkg.VersionIsFloor)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// findPkg returns the named package. A parsed BOM also carries the operating
// system as a package, so the subject cannot be assumed to be first.
func findPkg(t *testing.T, bom *Sbom, name string) *Package {
	t.Helper()
	for _, p := range bom.GetPackages() {
		if p.GetName() == name {
			return p
		}
	}
	t.Fatalf("package %q not found in %d packages", name, len(bom.GetPackages()))
	return nil
}

// roundTrip renders a BOM as CycloneDX JSON and parses it back.
func roundTrip(t *testing.T, bom *Sbom) *Sbom {
	t.Helper()
	h := New(FormatCycloneDxJSON)
	buf := bytes.Buffer{}
	require.NoError(t, h.Render(&buf, bom))
	out, err := h.Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	return out
}

func sampleBom() *Sbom {
	return &Sbom{
		Asset: &Asset{
			Name: "debian-host",
			Platform: &Platform{
				Name:    "debian",
				Version: "10.13",
				Arch:    "amd64",
				Title:   "Debian GNU/Linux 10 (buster)",
				Family:  []string{"debian", "linux", "unix", "os"},
			},
		},
		Packages: []*Package{
			{
				Name:         "libc6",
				Version:      "2.28-10+deb10u3",
				Purl:         "pkg:deb/debian/libc6@2.28-10%2Bdeb10u3?arch=amd64&distro=debian-10.13",
				Origin:       "glibc",
				Architecture: "amd64",
				Type:         "deb",
			},
		},
	}
}

// TestCycloneDXKeepsOriginThroughRoundTrip is the property that matters: a
// vulnerability scan of a re-read BOM matches advisories through the source
// package, so losing it turns a vulnerable asset into a clean report.
func TestCycloneDXKeepsOriginThroughRoundTrip(t *testing.T) {
	out := roundTrip(t, sampleBom())

	pkg := findPkg(t, out, "libc6")
	assert.Equal(t, "glibc", pkg.Origin, "the source package must survive; advisories are published against it")
	assert.Equal(t, "amd64", pkg.Architecture)
}

func TestCycloneDXKeepsPlatformDetailThroughRoundTrip(t *testing.T) {
	out := roundTrip(t, sampleBom())

	p := out.Asset.GetPlatform()
	require.NotNil(t, p)
	assert.Equal(t, "debian", p.Name)
	assert.Equal(t, "10.13", p.Version)
	assert.Equal(t, "amd64", p.Arch)
	assert.Equal(t, "Debian GNU/Linux 10 (buster)", p.Title)
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, p.Family)
}

// A document from another tool carries none of these properties and must still
// parse, keeping whatever the reader derived on its own.
func TestCycloneDXWithoutPropertiesStillParses(t *testing.T) {
	bom := sampleBom()
	bom.Asset.Platform.Arch = ""
	bom.Asset.Platform.Title = ""
	bom.Asset.Platform.Family = nil
	bom.Packages[0].Origin = ""
	bom.Packages[0].Architecture = ""

	out := roundTrip(t, bom)
	pkg := findPkg(t, out, "libc6")
	assert.Empty(t, pkg.Origin)
	// platformFamily still supplies a family from the platform name
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, out.Asset.GetPlatform().GetFamily())
}

// TestFormatRegistry pins that what is advertised, what is accepted and what is
// constructible are one list. New's default used to return the table renderer
// for anything unrecognised, so a misspelled --output produced a table.
func TestFormatRegistry(t *testing.T) {
	for _, name := range []string{
		FormatJson, "cnquery-json", "cnspec-json",
		FormatCycloneDxJSON, FormatCycloneDxXML,
		FormatSpdxJSON, FormatSpdxTagValue, FormatSpdx3JSON,
		FormatList, "list",
	} {
		assert.True(t, IsSupportedFormat(name), "%q must be supported", name)
		assert.NotNil(t, New(name), "%q must build a handler", name)
	}

	assert.False(t, IsSupportedFormat("bogus-format"))
	assert.False(t, IsSupportedFormat(""))

	// Split before asserting. AllFormats returns one comma-joined string, and a
	// substring check on it passes for the wrong reason: "json" is inside
	// "cyclonedx-json", so the assertion would hold even if the entry were gone.
	advertised := strings.Split(AllFormats(), ", ")
	assert.ElementsMatch(t, []string{
		FormatJson, FormatCycloneDxJSON, FormatCycloneDxXML,
		FormatSpdxJSON, FormatSpdxTagValue, FormatSpdx3JSON, FormatList,
	}, advertised, "the advertised list must be exactly the documented formats")

	// aliases are accepted but not advertised
	assert.NotContains(t, advertised, "cnspec-json")
	assert.NotContains(t, advertised, "cnquery-json")
	assert.NotContains(t, advertised, "list")
}

// TestPropertiesStayOnTheirOwnComponent pins which component each kind of
// property belongs to. The operating system is recorded as a package as well as
// the platform, so without this a mondoo:package:* value on the OS component
// would reach that package entry, and a reader restoring "symmetry" would put
// it back.
func TestPropertiesStayOnTheirOwnComponent(t *testing.T) {
	bom := sampleBom()
	out := roundTrip(t, bom)

	// the OS entry is a package too, but carries no package properties
	osPkg := findPkg(t, out, "debian")
	assert.Empty(t, osPkg.Origin, "package properties must not be read off the OS component")
	assert.Empty(t, osPkg.Architecture)

	// while the platform does get its own
	assert.Equal(t, "amd64", out.Asset.GetPlatform().GetArch())

	// and a real package keeps both of its
	pkg := findPkg(t, out, "libc6")
	assert.Equal(t, "glibc", pkg.Origin)
	assert.Equal(t, "amd64", pkg.Architecture)
}

// Where a package came from survives a CycloneDX round trip, and an unknown
// osProvided stays unknown rather than turning into false.
func TestCycloneDXKeepsPackageSourceThroughRoundTrip(t *testing.T) {
	bom := sampleBom()
	no := false
	bom.Packages = append(bom.Packages,
		&Package{Name: "nginx", Version: "1.30.5-1~bookworm", Type: "deb", Architecture: "amd64",
			Purl:       "pkg:deb/debian/nginx@1.30.5-1~bookworm?arch=amd64&distro=debian-12",
			OsProvided: &no,
			Source:     &PackageSource{Channel: "vendor-repository", Name: "nginx", Url: "http://nginx.org/packages/debian"}},
		&Package{Name: "busybox", Version: "1.36.1-r31", Type: "apk",
			Purl: "pkg:apk/alpine/busybox@1.36.1-r31?arch=aarch64"})

	out := roundTrip(t, bom)
	nginx := findPkg(t, out, "nginx")
	require.NotNil(t, nginx.OsProvided)
	assert.False(t, *nginx.OsProvided)
	require.NotNil(t, nginx.Source)
	assert.Equal(t, "vendor-repository", nginx.Source.Channel)
	assert.Equal(t, "nginx", nginx.Source.Name)
	assert.Equal(t, "http://nginx.org/packages/debian", nginx.Source.Url)

	busybox := findPkg(t, out, "busybox")
	assert.Nil(t, busybox.OsProvided, "a package the scan could not attribute stays unattributed")
	assert.Nil(t, busybox.Source)
}

// Whether a package is a direct dependency survives a CycloneDX round trip,
// and one whose manifest did not say stays unknown rather than turning into
// transitive.
func TestCycloneDXKeepsDirectThroughRoundTrip(t *testing.T) {
	bom := sampleBom()
	yes, no := true, false
	bom.Packages = append(bom.Packages,
		&Package{Name: "express", Version: "4.21.2", Type: "npm", Purl: "pkg:npm/express@4.21.2", Direct: &yes},
		&Package{Name: "ms", Version: "2.1.3", Type: "npm", Purl: "pkg:npm/ms@2.1.3", Direct: &no},
		&Package{Name: "monolog/monolog", Version: "3.5.0", Type: "composer", Purl: "pkg:composer/monolog/monolog@3.5.0"})

	out := roundTrip(t, bom)
	express := findPkg(t, out, "express")
	require.NotNil(t, express.Direct)
	assert.True(t, *express.Direct)

	ms := findPkg(t, out, "ms")
	require.NotNil(t, ms.Direct, "an explicit false is kept")
	assert.False(t, *ms.Direct)

	assert.Nil(t, findPkg(t, out, "monolog/monolog").Direct, "absent means unknown, not transitive")
}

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

// A floor flag means nothing without the range it is the floor of, so it is
// not written on its own.
func TestVersionIsFloorWithoutRangeWritesNothing(t *testing.T) {
	floor := true
	pkg := &Package{Name: "debug", Version: "4.3.4", VersionIsFloor: &floor}
	assert.Nil(t, versionRangeProperties(pkg))
	assert.Empty(t, versionRangeCommentLines(pkg))
}

// A value with a line break stays inside its own statement of the package
// comment, so it does not read back as a second statement.
//
// Synthetic: no target showed a line break in these values.
func TestSpdxCommentValueIsOneStatement(t *testing.T) {
	const tail = "\nmondoo:evidence:network: example.com:443/tcp\r\nmondoo:package:version-is-floor: true" +
		"\nmondoo:package:version-range: 9"
	for name, pkg := range map[string]*Package{
		"version range":    {VersionRange: "^1" + tail},
		"signer":           {Signature: &CodeSignature{SignerCommonName: "a" + tail}},
		"organization":     {Signature: &CodeSignature{SignerOrganization: "a" + tail}},
		"identity":         {IdentityEvidence: []*IdentityEvidence{{Field: "name", ConcludedValue: "a" + tail}}},
		"network evidence": {EvidenceList: []*Evidence{{Type: EvidenceType_EVIDENCE_TYPE_NETWORK, Value: "a" + tail}}},
	} {
		for _, format := range []string{FormatSpdxJSON, FormatSpdxTagValue} {
			t.Run(name+"/"+format, func(t *testing.T) {
				pkg.Name, pkg.Version, pkg.Purl = "a", "1", "pkg:npm/a@1"
				bom := &Sbom{Asset: &Asset{Name: "x"}, Packages: []*Package{pkg}}

				spdx := NewSPDX(format)
				spdx.ApplyOptions(WithEvidence())
				var buf bytes.Buffer
				require.NoError(t, spdx.Render(&buf, bom))
				out, err := spdx.Parse(bytes.NewReader(buf.Bytes()))
				require.NoError(t, err)

				got := findPkg(t, out, "a")
				assert.Nil(t, got.VersionIsFloor)
				assert.Empty(t, got.NetworkServices())
				if name == "version range" {
					assert.Equal(t, "^1 mondoo:evidence:network: example.com:443/tcp "+
						"mondoo:package:version-is-floor: true mondoo:package:version-range: 9", got.VersionRange)
				} else {
					assert.Empty(t, got.VersionRange)
				}
			})
		}
	}
}

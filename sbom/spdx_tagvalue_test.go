// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: line breaks and text tags in every free-form field of a document;
// no target showed this.
func TestSpdxTagValue_everyValueReadsBackAsOneValue(t *testing.T) {
	const tail = "\nPackageName: extra\rSPDXID: SPDXRef-extra\u0085</text>\nPackageName: more\n<text>"
	const line = " PackageName: extra SPDXID: SPDXRef-extra &lt;/text> PackageName: more &lt;text>"
	bom := &Sbom{
		Generator: &Generator{Vendor: "vendor" + tail, Name: "tool" + tail, Version: "1"},
		Asset:     &Asset{Name: "asset" + tail, Platform: &Platform{Name: "debian", Version: "13" + tail}},
		Packages: []*Package{
			{
				Name: "a" + tail, Version: "1" + tail, Location: "/a" + tail, Supplier: "supplier" + tail,
				Description: "text" + tail, Copyright: []string{"2026" + tail},
				Purl:   "pkg:npm/a@1",
				Cpes:   []string{"cpe:2.3:a:a:a:1" + tail},
				Hashes: []*Hash{{Alg: "SHA-256", Value: "ab" + tail}},
				Licenses: []*License{
					DeclaredLicense("LicenseRef-x" + tail),
					ConcludedLicense("MIT", "/LICENSE"+tail, 0.5),
				},
				IdentityEvidence: []*IdentityEvidence{{Field: "name", ConcludedValue: "a" + tail}},
			},
			{Name: "b", Version: "2", Purl: "pkg:npm/b@2", License: "MIT"},
		},
	}

	for _, version := range []string{"2.1", "2.2", "2.3"} {
		t.Run(version, func(t *testing.T) {
			spdx := NewSPDX(FormatSpdxTagValue)
			spdx.Version = version
			var buf bytes.Buffer
			require.NoError(t, spdx.Render(&buf, bom))

			got, err := NewSPDX(FormatSpdxTagValue).Parse(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err, buf.String())
			require.Len(t, got.Packages, 2, buf.String())

			pkg := findPkg(t, got, "a"+line)
			assert.Equal(t, "1"+line, pkg.Version)
			assert.Equal(t, "/a"+line, pkg.Location)
			assert.Equal(t, "pkg:npm/a@1", pkg.Purl)
			assert.Len(t, pkg.Cpes, 1)
			assert.Equal(t, "text\nPackageName: extra\nSPDXID: SPDXRef-extra &lt;/text>\nPackageName: more\n&lt;text>", pkg.Description)
			assert.Equal(t, "asset"+line, got.Asset.Name)
		})
	}
}

// Synthetic: values that need no change.
func TestSpdxTagValue_otherTextStaysAsItIs(t *testing.T) {
	for _, s := range []string{"", "left-pad", "a\tb", "<b> & text", "Größe  x "} {
		assert.Equal(t, s, spdxTagValueLine(s))
		assert.Equal(t, s, spdxTagValueText(s))
	}
	assert.Equal(t, "a\nb\n", spdxTagValueText("a\r\nb\r"))
	assert.Equal(t, "cpe:2.3:a:b%20c%0Ad", spdxTagValueLocator("cpe:2.3:a:b c\nd"))
}

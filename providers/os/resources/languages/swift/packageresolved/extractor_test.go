// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packageresolved

import (
	"os"
	"strings"
	"testing"

	"github.com/package-url/packageurl-go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/sbom"
)

func TestPackageResolvedV2(t *testing.T) {
	f, err := os.Open("./testdata/v2.Package.resolved")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "Package.resolved")
	require.NoError(t, err)

	assert.Nil(t, info.Root())
	assert.Nil(t, info.Direct())

	transitive := info.Transitive()
	assert.Equal(t, 3, len(transitive))

	p := transitive.Find("alamofire")
	require.NotNil(t, p)
	assert.Equal(t, "5.8.1", p.Version)
	// The purl names the repository the pin is fetched from; the identity
	// alone has no namespace, which the purl spec requires for swift.
	assert.Equal(t, "pkg:swift/github.com/Alamofire/Alamofire@5.8.1", p.Purl)
	assert.Equal(t, []*sbom.Evidence{{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: "Package.resolved"}}, p.EvidenceList)

	p = transitive.Find("swift-argument-parser")
	require.NotNil(t, p)
	assert.Equal(t, "1.2.3", p.Version)
}

func TestPackageResolvedV1(t *testing.T) {
	f, err := os.Open("./testdata/v1.Package.resolved")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "Package.resolved")
	require.NoError(t, err)

	transitive := info.Transitive()
	assert.Equal(t, 2, len(transitive))

	p := transitive.Find("Alamofire")
	require.NotNil(t, p)
	assert.Equal(t, "5.8.1", p.Version)

	p = transitive.Find("Kingfisher")
	require.NotNil(t, p)
	assert.Equal(t, "7.10.1", p.Version)
	assert.Equal(t, "pkg:swift/github.com/onevcat/Kingfisher@7.10.1", p.Purl)
}

func TestPackageResolvedPinKinds(t *testing.T) {
	// Measured: openclaw 9413b3f2 apps/macos/Package.resolved, 2026-12-10,
	// the axorcist pin as written. Synthetic: the two local pins, whose
	// kinds pin a directory on the build machine; openclaw has none.
	resolved := `{
  "pins" : [
    {
      "identity" : "axorcist",
      "kind" : "remoteSourceControl",
      "location" : "https://github.com/openclaw/AXorcist.git",
      "state" : {
        "revision" : "6322e77a934e42f95ec912a32bdc9af014b5524e",
        "version" : "0.2.2"
      }
    },
    {
      "identity" : "localdep",
      "kind" : "localSourceControl",
      "location" : "/Users/dev/src/localdep",
      "state" : { "revision" : "abc", "version" : "1.0.0" }
    },
    {
      "identity" : "vendored",
      "kind" : "fileSystem",
      "location" : "/Users/dev/src/vendored",
      "state" : { }
    }
  ],
  "version" : 2
}`
	info, err := (&Extractor{}).Parse(strings.NewReader(resolved), "Package.resolved")
	require.NoError(t, err)
	transitive := info.Transitive()
	require.Len(t, transitive, 3, "local pins stay in the inventory")

	p := transitive.Find("axorcist")
	require.NotNil(t, p)
	assert.Equal(t, "pkg:swift/github.com/openclaw/AXorcist@0.2.2", p.Purl)
	_, err = packageurl.FromString(p.Purl)
	assert.NoError(t, err)

	for _, name := range []string{"localdep", "vendored"} {
		p := transitive.Find(name)
		require.NotNil(t, p, name)
		assert.Empty(t, p.Purl, name)
	}
}

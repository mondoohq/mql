// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
	"go.mondoo.com/mql/sbom"
	"go.mondoo.com/mql/types"
)

// Imported Windows SBOMs need windows/app, windows/appx, windows/hotfix and
// web-app packages in the recording, otherwise packages.list comes back empty and
// vulnerability matching has nothing to chew on. Hotfix entries also carry
// no purl, so the recording ID must fall back to the package name.
func TestNewRecording_WindowsPackages(t *testing.T) {
	asset := &inventory.Asset{
		Name: "WIN-TEST01",
		Platform: &inventory.Platform{
			Name:    "windows",
			Title:   "Microsoft Windows Server 2012 R2 Standard",
			Version: "9600",
			Arch:    "AMD64",
			Family:  []string{"windows", "os"},
		},
	}

	doc := &sbom.Sbom{
		Asset: &sbom.Asset{
			Name: asset.Name,
			Platform: &sbom.Platform{
				Name:    asset.Platform.Name,
				Title:   asset.Platform.Title,
				Version: asset.Platform.Version,
				Arch:    asset.Platform.Arch,
				Family:  asset.Platform.Family,
			},
		},
		Packages: []*sbom.Package{
			{Name: "alpine-baselayout", Version: "3.4.3-r2", Purl: "pkg:apk/alpine/alpine-baselayout@3.4.3-r2", Type: "apk"},
			{Name: "busybox", Version: "1.36.1", Purl: "pkg:yocto/core/busybox@1.36.1", Type: "yocto"},
			{Name: "VMware Tools", Version: "12.1.5.20735119", Purl: "pkg:windows/windows/VMware%20Tools@12.1.5.20735119", Type: "windows/app"},
			{Name: "Microsoft.UI.Xaml.2.4", Version: "2.42007.9001.0", Purl: "pkg:windows/windows/Microsoft.UI.Xaml.2.4@2.42007.9001.0", Type: "windows/appx"},
			{Name: "KB2919355", Type: "windows/hotfix"},
			{Name: "KB2999226", Type: "windows/hotfix"},
			{Name: "Adobe Acrobat", Version: "1.0", Purl: "pkg:web-app/chrome/Adobe%20Acrobat@1.0?app_id=dadckofbdkccdemmkofcgkcbpjbnafgf&arch=AMD64&install-scope=user", Type: "web-app"},
		},
	}

	rec, err := newRecording(asset, doc)
	require.NoError(t, err)

	packages, ok := rec.GetResource("packages", "")
	require.True(t, ok, "packages resource must exist")

	list, ok := packages.Fields["list"]
	require.True(t, ok, "packages.list field must exist")

	refs, ok := list.Value.([]any)
	require.True(t, ok, "packages.list must be an array")
	assert.Len(t, refs, 7, "every supported os package type must show up in packages.list")

	seenIDs := map[string]bool{}
	for i, pkg := range doc.Packages {
		// Mirror the production fallback (newOsPackage): use purl when set,
		// else name. Hotfixes have no purl so the recording must key them by
		// name to keep IDs unique.
		lookupKey := pkg.Purl
		if lookupKey == "" {
			lookupKey = pkg.Name
		}
		pkgRes, ok := rec.GetResource("package", lookupKey)
		require.Truef(t, ok, "package %d (%s) missing from recording", i, pkg.Name)
		assert.NotEmptyf(t, pkgRes.ID, "package %s recording ID must not be empty", pkg.Name)
		assert.Falsef(t, seenIDs[pkgRes.ID], "package ID %q collides between two recording resources", pkgRes.ID)
		seenIDs[pkgRes.ID] = true
	}
}

// A Trivy SBOM of a Java image lists its jars as maven components, and of a Go
// binary its modules as golang ones. The SBOM packs only read packages,
// python.packages and npm.packages, so a package type without a resource of its
// own must land in packages, with its type as the format, or it never reaches
// vulnerability analysis. npm and PyPI keep their own
// resources, and a component with no type (the operating system) stays out.
//
// Measured: purls copied from Trivy 0.77.0 CycloneDX SBOMs of Red Hat UBI 8.10
// images, 2026-12-08.
func TestNewRecording_LanguagePackages(t *testing.T) {
	asset := &inventory.Asset{
		Name: "registry.example.com/app:1.0",
		Platform: &inventory.Platform{
			Name:    "redhat",
			Version: "8.10",
			Family:  []string{"redhat", "linux", "unix", "os"},
		},
	}

	doc := &sbom.Sbom{
		Asset: &sbom.Asset{
			Name: asset.Name,
			Platform: &sbom.Platform{
				Name:    asset.Platform.Name,
				Version: asset.Platform.Version,
				Family:  asset.Platform.Family,
			},
		},
		Packages: []*sbom.Package{
			{Name: "redhat", Version: "8.10"},
			{Name: "glibc", Version: "2.28-251.el8_10.25", Purl: "pkg:rpm/redhat/glibc@2.28-251.el8_10.25?arch=x86_64&distro=redhat-8.10", Type: "rpm"},
			{Name: "logback-classic", Version: "1.2.13", Purl: "pkg:maven/ch.qos.logback/logback-classic@1.2.13", Type: "maven",
				License: "EPL-1.0 OR LGPL-2.1-only", InstallDate: "2025-11-03T09:12:44+01:00"}, //nolint:staticcheck // SA1019: the importers fill the legacy scalar
			{Name: "github.com/spf13/pflag", Version: "v1.0.5", Purl: "pkg:golang/github.com/spf13/pflag@v1.0.5", Type: "golang"},
			{Name: "lru-cache", Version: "10.1.0", Purl: "pkg:npm/lru-cache@10.1.0", Type: "npm",
				Description: "A cache object that deletes the least-recently-used items.", Vendor: "Isaac Z. Schlueter <i@izs.me>", License: "ISC"}, //nolint:staticcheck // SA1019: the importers fill the legacy scalar
			{Name: "certifi", Version: "2025.4.26", Purl: "pkg:pypi/certifi@2025.4.26", Type: "pypi"},
		},
	}

	rec, err := newRecording(asset, doc)
	require.NoError(t, err)

	listIDs := func(resource, id, field string) []string {
		t.Helper()
		res, ok := rec.GetResource(resource, id)
		require.Truef(t, ok, "%s resource must exist", resource)
		refs, ok := res.Fields[field].Value.([]any)
		require.Truef(t, ok, "%s.%s must be an array", resource, field)
		ids := []string{}
		for _, ref := range refs {
			ids = append(ids, ref.(*llx.MockResource).ID)
		}
		return ids
	}

	assert.Equal(t, []string{
		"pkg:rpm/redhat/glibc@2.28-251.el8_10.25?arch=x86_64&distro=redhat-8.10",
		"pkg:maven/ch.qos.logback/logback-classic@1.2.13",
		"pkg:golang/github.com/spf13/pflag@v1.0.5",
	}, listIDs("packages", "", "list"))
	assert.Equal(t, []string{"pkg:npm/lru-cache@10.1.0"}, listIDs("npm.packages", "npm.packages", "list"))
	assert.Equal(t, []string{"pkg:pypi/certifi@2025.4.26"}, listIDs("python", "python", "packages"))

	// The type is the format, so a consumer can tell a jar from an rpm.
	jar, ok := rec.GetResource("package", "pkg:maven/ch.qos.logback/logback-classic@1.2.13")
	require.True(t, ok)
	assert.Equal(t, "maven", jar.Fields["format"].Value)
	// Fields the platform's SBOM pack reads must be recorded, or they come
	// back as errors: the error text is stored as the package's vendor and
	// description, and a failed license or installDate marks the scan degraded.
	for _, field := range []string{"status", "vendor", "description", "license", "installDate"} {
		f, ok := jar.Fields[field]
		require.Truef(t, ok, "package.%s must be recorded", field)
		assert.Nilf(t, f.Error, "package.%s", field)
	}
	assert.Equal(t, "EPL-1.0 OR LGPL-2.1-only", jar.Fields["license"].Value)
	installed := jar.Fields["installDate"]
	assert.Equal(t, types.Time, installed.Type)
	assert.Equal(t, time.Date(2025, 11, 3, 8, 12, 44, 0, time.UTC), installed.Value.(*time.Time).UTC())

	// A document that gives no install date records null, not an error.
	rpm, ok := rec.GetResource("package", "pkg:rpm/redhat/glibc@2.28-251.el8_10.25?arch=x86_64&distro=redhat-8.10")
	require.True(t, ok)
	assert.Equal(t, types.Time, rpm.Fields["installDate"].Type)
	assert.Nil(t, rpm.Fields["installDate"].Value)
	assert.Nil(t, rpm.Fields["installDate"].Error)
	assert.Equal(t, "", rpm.Fields["license"].Value)

	// The npm and Python fields the pack reads are recorded too.
	npm, ok := rec.GetResource("npm.package", "pkg:npm/lru-cache@10.1.0")
	require.True(t, ok)
	assert.Equal(t, "A cache object that deletes the least-recently-used items.", npm.Fields["description"].Value)
	assert.Equal(t, "Isaac Z. Schlueter <i@izs.me>", npm.Fields["author"].Value)
	assert.Equal(t, "ISC", npm.Fields["license"].Value)

	py, ok := rec.GetResource("python.package", "pkg:pypi/certifi@2025.4.26")
	require.True(t, ok)
	for _, field := range []string{"osOwned", "osPackage"} {
		f, ok := py.Fields[field]
		require.Truef(t, ok, "python.package.%s must be recorded", field)
		assert.Nilf(t, f.Error, "python.package.%s", field)
		assert.Nilf(t, f.Value, "python.package.%s is unknown for a document", field)
	}
}

func TestSbomParseCLIFormat(t *testing.T) {
	s := &sbomProviderService{}

	res, err := s.ParseCLI(&plugin.ParseCLIReq{Args: []string{"bom.json"}})
	require.NoError(t, err)
	assert.Empty(t, res.Asset.Connections[0].Options[sbomFormatOption])

	res, err = s.ParseCLI(&plugin.ParseCLIReq{
		Args:  []string{"bom.xml"},
		Flags: map[string]*llx.Primitive{"format": llx.StringPrimitive("CycloneDX-XML")},
	})
	require.NoError(t, err)
	assert.Equal(t, "bom.xml", res.Asset.Connections[0].Path)
	assert.Equal(t, sbom.FormatCycloneDxXML, res.Asset.Connections[0].Options[sbomFormatOption])

	_, err = s.ParseCLI(&plugin.ParseCLIReq{
		Args:  []string{"bom.json"},
		Flags: map[string]*llx.Primitive{"format": llx.StringPrimitive("cyclone")},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cyclone")
}

func TestParseSbomFormat(t *testing.T) {
	data, err := os.ReadFile("../sbom/testdata/alpine-319.spdx.json")
	require.NoError(t, err)

	bom, err := parseSbom(data, "")
	require.NoError(t, err)
	assert.NotEmpty(t, bom.Packages)

	bom, err = parseSbom(data, sbom.FormatSpdxJSON)
	require.NoError(t, err)
	assert.NotEmpty(t, bom.Packages)

	_, err = parseSbom(data, sbom.FormatCycloneDxJSON)
	require.Error(t, err)
	assert.Contains(t, err.Error(), sbom.FormatCycloneDxJSON)
}

// An inventory can list several SBOM files. Each asset has the packages of its
// own, also after the next one connected.
func TestSbomRecordingsOfSeveralAssets(t *testing.T) {
	connect := func(name, purl string) *recording.Upstream {
		rec, err := sbomRecording(&inventory.Asset{Name: name}, &sbom.Sbom{
			Asset:    &sbom.Asset{Name: name, Platform: &sbom.Platform{Name: "debian"}},
			Packages: []*sbom.Package{{Name: name + "-pkg", Purl: purl, Type: "deb"}},
		})
		require.NoError(t, err)
		return rec
	}
	first := connect("first", "pkg:deb/debian/first-pkg@1")
	second := connect("second", "pkg:deb/debian/second-pkg@1")

	assert.Equal(t, "first", first.Asset().Name)
	for rec, want := range map[*recording.Upstream]string{
		first:  "pkg:deb/debian/first-pkg@1",
		second: "pkg:deb/debian/second-pkg@1",
	} {
		fields, ok := rec.GetResource(llx.AssetRecordingLookup{}, "packages", "")
		require.True(t, ok)
		list := fields["list"].Value.([]any)
		require.Len(t, list, 1)
		assert.Equal(t, want, list[0].(*llx.MockResource).ID)
	}
}

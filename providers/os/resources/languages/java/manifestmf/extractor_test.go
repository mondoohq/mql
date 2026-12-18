// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package manifestmf

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/sbom"
)

func TestManifestExtractorSimple(t *testing.T) {
	f, err := os.Open("./testdata/simple.MANIFEST.MF")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "META-INF/MANIFEST.MF")
	require.NoError(t, err)

	root := info.Root()
	require.NotNil(t, root)
	assert.Equal(t, "commons-lang3", root.Name)
	assert.Equal(t, "3.12.0", root.Version)
	assert.Equal(t, "The Apache Software Foundation", root.Vendor)
	assert.Equal(t, []*sbom.Evidence{{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: "META-INF/MANIFEST.MF"}}, root.EvidenceList)

	assert.Nil(t, info.Direct())

	transitive := info.Transitive()
	assert.Equal(t, 1, len(transitive))
}

func TestManifestExtractorOSGi(t *testing.T) {
	f, err := os.Open("./testdata/osgi.MANIFEST.MF")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "META-INF/MANIFEST.MF")
	require.NoError(t, err)

	root := info.Root()
	require.NotNil(t, root)
	// Prefers Bundle-SymbolicName over Implementation-Title
	assert.Equal(t, "org.apache.commons.lang3", root.Name)
	assert.Equal(t, "3.12.0", root.Version)
	assert.Equal(t, "The Apache Software Foundation", root.Vendor)
}

func TestManifestPurl(t *testing.T) {
	tests := []struct {
		name     string
		manifest string
		evidence string
		want     string
	}{
		{
			// Measured: spring-boot 94ed0620 gradle/wrapper/gradle-wrapper.jar,
			// META-INF/MANIFEST.MF as shipped (CRLF line endings), 2026-12-10.
			// Implementation-Title is a display title; the group comes from
			// Implementation-Vendor-Id and the artifact from the file name. The
			// manifest states no version and none is invented.
			name: "gradle wrapper",
			manifest: "Manifest-Version: 1.0\r\nImplementation-Title: Gradle Wrapper\r\n" +
				"Implementation-Vendor: Gradle, Inc.\r\nImplementation-Vendor-Id: org.gradle\r\n" +
				"SPDX-License-Identifier: Apache-2.0\r\nMain-Class: org.gradle.wrapper.GradleWrapperMain\r\n" +
				"Enable-Native-Access: ALL-UNNAMED\r\n\r\n",
			evidence: "/src/gradle/wrapper/gradle-wrapper.jar",
			want:     "pkg:maven/org.gradle/gradle-wrapper",
		},
		{
			// Measured: the same manifest, with the evidence path a scan of
			// a nested archive hands the extractor: the manifest inside it.
			name: "gradle wrapper, evidence inside the jar",
			manifest: "Manifest-Version: 1.0\r\nImplementation-Title: Gradle Wrapper\r\n" +
				"Implementation-Vendor-Id: org.gradle\r\n\r\n",
			evidence: "gradle/wrapper/gradle-wrapper.jar!META-INF/MANIFEST.MF",
			want:     "pkg:maven/org.gradle/gradle-wrapper",
		},
		{
			// Synthetic: an OSGi bundle; the symbolic name gives both parts.
			name:     "osgi symbolic name",
			manifest: "Bundle-SymbolicName: org.apache.commons.lang3;singleton:=true\nBundle-Version: 3.12.0\n",
			evidence: "/lib/commons-lang3-3.12.0.jar",
			want:     "pkg:maven/org.apache.commons/lang3@3.12.0",
		},
		{
			// Synthetic: a module name gives the group; a nested JAR's file
			// name, without its version, gives the artifact.
			name:     "automatic module name in a nested jar",
			manifest: "Implementation-Title: Widgets Core\nAutomatic-Module-Name: com.example.widgets\nImplementation-Version: 1.2.3\n",
			evidence: "/srv/app.war!WEB-INF/lib/widgets-core-1.2.3.jar",
			want:     "pkg:maven/com.example/widgets-core@1.2.3",
		},
		{
			// Synthetic: nothing names a group, so there is no purl.
			name:     "no group",
			manifest: "Implementation-Title: commons-lang3\nImplementation-Version: 3.12.0\n",
			evidence: "/lib/commons-lang3-3.12.0.jar",
			want:     "",
		},
		{
			// Synthetic: a group but no JAR file name to take the artifact from.
			name:     "group without an artifact",
			manifest: "Implementation-Title: Thing\nImplementation-Vendor-Id: org.example\n",
			evidence: "META-INF/MANIFEST.MF",
			want:     "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := (&Extractor{}).Parse(strings.NewReader(tt.manifest), tt.evidence)
			require.NoError(t, err)
			root := info.Root()
			require.NotNil(t, root, "the package stays in the inventory")
			assert.Equal(t, tt.want, root.Purl)
		})
	}
}

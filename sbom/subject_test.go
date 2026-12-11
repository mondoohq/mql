// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"testing"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
)

func TestSubjectOf(t *testing.T) {
	tests := []struct {
		name    string
		asset   *Asset
		want    subjectKind
		cdx     cyclonedx.ComponentType
		purpose string
	}{
		{
			// Synthetic: a BOM built by hand, with no asset at all.
			name: "no asset", asset: nil,
			want: subjectApplication, cdx: cyclonedx.ComponentTypeApplication, purpose: "APPLICATION",
		},
		{
			// Measured: the asset xgrep c65a59ed builds for a source tree
			// (pkg/sca/sca.go), 2026-12-10.
			name: "source tree", asset: &Asset{Name: "hugo", Platform: &Platform{Name: "filesystem"}},
			want: subjectApplication, cdx: cyclonedx.ComponentTypeApplication, purpose: "APPLICATION",
		},
		{
			// Synthetic: a repository asset whose family is its hosting
			// runtime, the shape pkg/report/sbomupload.go builds in xgrep.
			name: "repository", asset: &Asset{Platform: &Platform{Name: "github-repo", Family: []string{"github"}}},
			want: subjectApplication, cdx: cyclonedx.ComponentTypeApplication, purpose: "APPLICATION",
		},
		{
			// Synthetic: an image id in the form providers/os/id/containerid writes.
			// Its platform is the system inside the image, which must not win.
			name: "container image",
			asset: &Asset{
				PlatformIds: []string{"//platformid.api.mondoo.app/runtime/docker/images/sha256:abc"},
				Platform:    &Platform{Name: "alpine", Family: []string{"alpine", "linux", "unix", "os"}},
			},
			want: subjectContainer, cdx: cyclonedx.ComponentTypeContainer, purpose: "CONTAINER",
		},
		{
			// Synthetic: a host scan; the family is what identifies it.
			name: "host", asset: &Asset{Platform: &Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}}},
			want: subjectOperatingSystem, cdx: cyclonedx.ComponentTypeOS, purpose: "OPERATING_SYSTEM",
		},
		{
			// Synthetic: the id the CycloneDX parser gives an operating-system root.
			name:  "parsed operating-system root",
			asset: &Asset{PlatformIds: []string{"//platformid.api.mondoo.app/hostname/web-1"}},
			want:  subjectOperatingSystem, cdx: cyclonedx.ComponentTypeOS, purpose: "OPERATING_SYSTEM",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := subjectOf(&Sbom{Asset: tt.asset})
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.cdx, got.cycloneDXType())
			assert.Equal(t, tt.purpose, got.spdxPurpose())
			assert.NotEqual(t, cyclonedx.ComponentTypeDevice, got.cycloneDXType())
		})
	}
}

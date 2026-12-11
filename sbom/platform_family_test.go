// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/detector"
)

// TestOSFamiliesMatchDetector keeps osFamilies equal to the platforms the os
// provider's detector can name. A platform added to the detector without a row
// here comes back from a foreign SBOM with no family, and the SBOM query pack
// then collects none of its packages.
func TestOSFamiliesMatchDetector(t *testing.T) {
	want := map[string][]string{}
	for _, p := range detector.CatalogPlatforms() {
		want[p.Name] = p.Family
	}

	for name, family := range want {
		got, ok := osFamilies[name]
		if !ok || !slices.Equal(got, family) {
			t.Errorf("osFamilies[%q] = %v, the detector says %v; set it to:\n\t%q: %#v,", name, got, family, name, family)
		}
	}
	for name := range osFamilies {
		if _, ok := want[name]; !ok {
			t.Errorf("osFamilies has %q, which the detector no longer names; remove it or move it to foreignOSNames", name)
		}
	}
}

// TestForeignOSNamesResolve checks every alias leads to a family. An alias whose
// target is missing would quietly give the platform no family, and an alias for
// a name the detector already knows would shadow the detector's own entry.
func TestForeignOSNamesResolve(t *testing.T) {
	for alias, target := range foreignOSNames {
		_, isDetectorName := osFamilies[alias]
		assert.False(t, isDetectorName, fmt.Sprintf("%q is a detector name; it needs no alias", alias))
		assert.NotEmpty(t, osFamilies[target], fmt.Sprintf("alias %q points at %q, which has no family", alias, target))
	}
}

func TestPlatformFamily(t *testing.T) {
	// Trivy's name for Red Hat, as in a UBI 8 image SBOM.
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, platformFamily("redhat"))
	// The os-release ID, and the case another tool might write it in.
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, platformFamily("RHEL"))
	// A Trivy name that differs from mql's.
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, platformFamily("rocky"))
	assert.Equal(t, []string{"windows", "os"}, platformFamily("windows"))
	assert.Nil(t, platformFamily("no-such-os"))

	// The result is the caller's to keep; changing it must not change the table.
	got := platformFamily("debian")
	require.NotEmpty(t, got)
	got[0] = "changed"
	assert.Equal(t, "debian", osFamilies["debian"][0])
}

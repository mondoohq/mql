// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/detector"
)

// bottlerocketRpmPurl detects the platform of the mock the way a scan does,
// resolves the package managers for it and returns the platform and the purl
// of the single rpm package.
func bottlerocketRpmPurl(t *testing.T, path string) (*inventory.Platform, string) {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath(path))
	require.NoError(t, err)

	pf, ok := detector.OperatingSystems.Resolve(conn)
	require.True(t, ok)
	conn.Asset().Platform = pf

	pms, err := ResolveSystemPkgManagers(conn)
	require.NoError(t, err)
	require.Len(t, pms, 1)
	pkgs, err := pms[0].List()
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	return pf, pkgs[0].PUrl
}

// Inside a host container the rpm database is the container image's, so its
// purls name the container's distribution while the asset stays Bottlerocket.
func TestBottlerocketHostContainerPurls(t *testing.T) {
	pf, purl := bottlerocketRpmPurl(t, "./testdata/packages_bottlerocket_host_container.toml")
	assert.Equal(t, "bottlerocket", pf.Name)
	assert.Equal(t, "1.64.0", pf.Version)
	assert.Equal(t, "abcdef01", pf.Build)
	assert.Equal(t, "pkg:rpm/amazonlinux/python3@3.9.25-1.amzn2023.0.11?arch=aarch64&distro=amzn-2023", purl)
}

// On the host itself there is only the Bottlerocket os-release.
func TestBottlerocketHostPurlsUnchanged(t *testing.T) {
	pf, purl := bottlerocketRpmPurl(t, "./testdata/packages_bottlerocket_host.toml")
	assert.Equal(t, "bottlerocket", pf.Name)
	assert.Equal(t, "pkg:rpm/bottlerocket/python3@3.9.25-1.amzn2023.0.11?arch=aarch64&distro=bottlerocket-1.64.0", purl)
}

// A container whose distribution is not recognized keeps the host-named purls.
func TestBottlerocketUnknownContainerPurlsUnchanged(t *testing.T) {
	pf, purl := bottlerocketRpmPurl(t, "./testdata/packages_bottlerocket_unknown_container.toml")
	assert.Equal(t, "bottlerocket", pf.Name)
	// This pins today's behaviour, not a specification: the distro qualifier
	// mixes the container's os-release ID ("mystery") with the host's version
	// ("1.64.0"), because enrichFromBottlerocketRelease overwrites the version
	// but not the distro-id label.
	assert.Equal(t, "pkg:rpm/bottlerocket/python3@3.9.25-1.amzn2023.0.11?arch=aarch64&distro=mystery-1.64.0", purl)
}

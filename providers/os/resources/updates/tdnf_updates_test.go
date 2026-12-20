// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestParseTdnfUpdateinfoJSON(t *testing.T) {
	// Measured: Photon OS 5.0 (photon:5.0 container, aarch64), tdnf 3.6.5,
	// `tdnf -C -j updateinfo --info` after `tdnf makecache`, 2026-12-15.
	data, err := os.ReadFile("testdata/tdnf_updateinfo_photon5.json")
	require.NoError(t, err)
	list, err := ParseTdnfUpdateinfoJSON(data)
	require.NoError(t, err)

	// 9 package entries, 7 advisories: glibc and curl each update two packages
	names := []string{}
	for _, u := range list {
		names = append(names, u.Name)
		assert.Equal(t, "security", u.Category)
		assert.True(t, u.SeverityUnknown)
		assert.False(t, u.RestartUnknown)
		assert.Equal(t, RpmOSUpdateFormat, u.Format)
	}
	assert.Equal(t, []string{
		"PHSA-2026-5.0-1098", "PHSA-2026-5.0-1108", "PHSA-2026-5.0-1104", "PHSA-2026-5.0-1105",
		"PHSA-2026-5.0-1101", "PHSA-2026-5.0-1066", "PHSA-2026-5.0-1078",
	}, names)

	// glibc-libs does not need a reboot, glibc does: the advisory does.
	glibc := list[4]
	assert.True(t, glibc.Restart)
	assert.False(t, list[0].Restart)

	// Measured: the same container with no metadata cached prints [].
	list, err = ParseTdnfUpdateinfoJSON([]byte("[]"))
	require.NoError(t, err)
	assert.Empty(t, list)

	// Synthetic: other advisory types are lowercased like dnf's.
	list, err = ParseTdnfUpdateinfoJSON([]byte(`[{"Type":"Bugfix","UpdateID":"patch:PHBA-1","NeedsReboot":false}]`))
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "bugfix", list[0].Category)

	_, err = ParseTdnfUpdateinfoJSON([]byte("Error(1034)"))
	assert.Error(t, err)
}

func TestTdnfUpdateManagerNoCache(t *testing.T) {
	photon := &inventory.Asset{Platform: &inventory.Platform{Name: "photon", Version: "5.0", Family: []string{"linux", "unix"}}}
	// Measured: Photon OS 5.0 with no metadata cached: exit 0, [] on stdout,
	// the reason on stderr.
	conn, err := mock.New(0, photon, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
		tdnfUpdateinfoCmd: {
			Stdout: "[]",
			Stderr: "Error(1034) : cache only is set, but no repo data found\nError: Failed to synchronize cache for repo 'VMware Photon Linux 5.0 (aarch64) Updates'\n",
		},
	}}))
	require.NoError(t, err)
	um, err := ResolveSystemUpdateManager(conn)
	require.NoError(t, err)
	require.IsType(t, &TdnfUpdateManager{}, um)

	setStructuredErrors(t, false)
	_, err = um.List()
	require.Error(t, err, "no metadata must not read as no updates")

	setStructuredErrors(t, true)
	_, err = um.List()
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrNotFound))
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package platforms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAll(t *testing.T) {
	lists, err := All()
	require.NoError(t, err)

	names := Names(lists)
	assert.Contains(t, names, "ubuntu")
	assert.Contains(t, names, "tailscale-org")
	// "linux" is a family of the ubuntu platform, and "tailscale" is the
	// family of the tailscale platforms. No provider sets them as a platform.
	assert.NotContains(t, names, "linux")
	assert.NotContains(t, names, "tailscale")

	families := Families(lists)
	assert.Contains(t, families, "linux")
	assert.Contains(t, families, "tailscale")
	assert.NotContains(t, families, "ubuntu")
}

func TestRead(t *testing.T) {
	lists, err := Read("testdata/providers")
	require.NoError(t, err)

	assert.Equal(t, []plugin.PlatformList{
		{
			Provider: "alpha",
			Platforms: []*plugin.PlatformInfo{
				{Name: "alpha-org", Title: "Alpha Organization", Family: []string{"alpha"}, Kind: []string{"api"}, Runtime: []string{"alpha"}},
				{Name: "alpha-user"},
			},
		},
		{Provider: "beta"},
	}, lists)
}

func TestRead_NoProviders(t *testing.T) {
	lists, err := Read("testdata/providers/alpha")
	require.NoError(t, err)
	assert.Empty(t, lists)
}

func TestNames(t *testing.T) {
	names := Names([]plugin.PlatformList{
		{Provider: "alpha", Platforms: []*plugin.PlatformInfo{{Name: "alpha-org"}, {Name: "alpha-user"}}},
		{Provider: "beta"},
		{Provider: "gamma", Platforms: []*plugin.PlatformInfo{{Name: "gamma-host"}}},
	})
	assert.Equal(t, []string{"alpha-org", "alpha-user", "gamma-host"}, names)
}

func TestFamilies(t *testing.T) {
	families := Families([]plugin.PlatformList{
		{Provider: "alpha", Platforms: []*plugin.PlatformInfo{
			{Name: "alpha-org", Family: []string{"alpha"}},
			{Name: "alpha-host", Family: []string{"alpha", "alpha-compute"}},
		}},
		{Provider: "beta", Platforms: []*plugin.PlatformInfo{{Name: "beta-org"}}},
	})
	assert.Equal(t, []string{"alpha", "alpha", "alpha-compute"}, families)
}

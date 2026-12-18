// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package networki

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/local"
)

func localWindows() *neti {
	return &neti{
		connection: local.NewConnection(0, &inventory.Config{}, &inventory.Asset{}),
		platform:   &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}},
	}
}

func TestNativeInterfacesMatchPowerShell(t *testing.T) {
	want, err := localWindows().getWindowsGetNetIPInterfaceCmdInterfaces()
	require.NoError(t, err)
	require.NotEmpty(t, want)
	got, err := nativeWindowsInterfaces()
	require.NoError(t, err)

	want, got = AddOrUpdateInterfaces(nil, want), AddOrUpdateInterfaces(nil, got)
	for _, list := range [][]Interface{want, got} {
		for i := range list {
			list[i].enrichments = nil // applied above, and functions never compare equal
		}
	}
	assert.ElementsMatch(t, want, got)
}

func TestNativeNeighborsMatchPowerShell(t *testing.T) {
	want, err := localWindows().powershellNeighbors()
	require.NoError(t, err)
	require.NotEmpty(t, want)
	got, err := nativeWindowsNeighbors()
	require.NoError(t, err)

	// Only permanent entries are stable: the others age and expire between the
	// two reads.
	permanent := func(list []Neighbor) (res []Neighbor) {
		for _, n := range list {
			if n.State == "permanent" {
				res = append(res, n)
			}
		}
		return res
	}
	require.NotEmpty(t, permanent(want))
	assert.ElementsMatch(t, permanent(want), permanent(got))
}

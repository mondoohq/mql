// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package packages

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/local"
)

func TestNativeComponentHintsMatchPowerShell(t *testing.T) {
	w := &WinPkgManager{conn: local.NewConnection(0, &inventory.Config{}, &inventory.Asset{})}
	want := w.remoteComponentHints()
	require.NotEmpty(t, want.MachinePath)
	require.NotEmpty(t, want.Services)

	got, err := nativeComponentHints(defaultNativeRegistryReader{})
	require.NoError(t, err)
	assert.Equal(t, want.MachinePath, got.MachinePath)
	// the script lists the services in its own order
	slices.Sort(want.Services)
	slices.Sort(got.Services)
	assert.Equal(t, want.Services, got.Services)
	assert.ElementsMatch(t, want.Profiles, got.Profiles)
}

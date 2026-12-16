// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package packages

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/local"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// The tests below compare each native read with the PowerShell run it
// replaces, on the machine they run on.

func TestNativeDotNetFrameworkMatchesPowerShell(t *testing.T) {
	w := &WinPkgManager{
		conn:     local.NewConnection(0, &inventory.Config{}, &inventory.Asset{}),
		platform: &inventory.Platform{Name: "windows", Arch: "amd64"},
	}
	t.Setenv(shared.WindowsNativeEnv, "0")
	want, err := w.getDotNetFramework()
	require.NoError(t, err)
	require.NotEmpty(t, want, "every supported Windows has .NET Framework 4.x")

	t.Setenv(shared.WindowsNativeEnv, "1")
	got, err := w.getDotNetFramework()
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

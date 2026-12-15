// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package reboot

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/local"
	"go.mondoo.com/mql/providers/os/registry"
)

func TestNativeRebootPendingMatchesPowerShell(t *testing.T) {
	want, err := (&WinReboot{conn: local.NewConnection(0, &inventory.Config{}, &inventory.Asset{})}).powershellRebootPending()
	require.NoError(t, err)
	got, err := anyKeyExists(registry.NativeRegistryKeyExists, rebootPendingKeys)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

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
)

// On a host without Oracle both sides are empty; the test then only shows that
// absent keys are not taken for a failure.
func TestNativeOracleRegistryMatchesPowerShell(t *testing.T) {
	src := &nativeSoftware{reader: defaultNativeRegistryReader{}}
	got := readOracleRegistry(src)
	require.NoError(t, src.err)
	want := remoteOracleRegistry(local.NewConnection(0, &inventory.Config{}, &inventory.Asset{}))
	assert.Equal(t, want.InstLoc, got.InstLoc)
	assert.ElementsMatch(t, want.Homes, got.Homes)
}

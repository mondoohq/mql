// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package serialnumber

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/detector"
)

// Every logical partition on a Power server reports the server's serial, so
// it must not become the partition's platform id.
func TestSerialNumber_AIXPartition(t *testing.T) {
	conn, err := mock.New(1, &inventory.Asset{}, mock.WithPath("../../resources/smbios/testdata/aix.toml"))
	require.NoError(t, err)

	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)

	serial, err := SerialNumber(conn, platform)
	require.NoError(t, err)
	assert.Empty(t, serial)
}

func TestSerialNumber_AIXFullSystem(t *testing.T) {
	conn, err := mock.New(2, &inventory.Asset{}, mock.WithPath("../../resources/smbios/testdata/aix-full-system.toml"))
	require.NoError(t, err)

	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)

	serial, err := SerialNumber(conn, platform)
	require.NoError(t, err)
	assert.Equal(t, "10ABCDE", serial)
}

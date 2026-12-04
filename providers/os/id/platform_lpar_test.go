// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package id_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/id"
	"go.mondoo.com/mql/providers/os/id/ids"
)

// Logical partitions on one Power server share its serial number. A partition
// is identified by its partition UUID instead, so two partitions never meet
// on one platform id.
func TestIdentifyPlatform_AIXPartition(t *testing.T) {
	conn, err := mock.New(101, &inventory.Asset{}, mock.WithPath("../resources/smbios/testdata/aix.toml"))
	require.NoError(t, err)

	fp, _, err := id.IdentifyPlatform(conn, &plugin.ConnectReq{}, nil,
		[]string{ids.IdDetector_SerialNumber, ids.IdDetector_BiosUUID})
	require.NoError(t, err)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/bios-uuid/7f94d9b8-6b90-4f11-a8a3-f670122d7e83"}, fp.PlatformIDs)
}

func TestIdentifyPlatform_AIXFullSystem(t *testing.T) {
	conn, err := mock.New(102, &inventory.Asset{}, mock.WithPath("../resources/smbios/testdata/aix-full-system.toml"))
	require.NoError(t, err)

	fp, _, err := id.IdentifyPlatform(conn, &plugin.ConnectReq{}, nil,
		[]string{ids.IdDetector_SerialNumber, ids.IdDetector_BiosUUID})
	require.NoError(t, err)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/serialnumber/10ABCDE"}, fp.PlatformIDs)
}

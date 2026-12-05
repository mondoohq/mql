// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// Measured: macOS 27.2 VM, `ifconfig en0` run by mql as a regular user,
// 2026-12-05. macOS prints the placeholder 02:00:00:00:00:00 for the address.
const ifconfigEn0Redacted = `en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=463<RXCSUM,TXCSUM,TSO4,TSO6,CHANNEL_IO>
	ether 02:00:00:00:00:00
	inet6 fe80::143b:7df1:e6ce:9628%en0 prefixlen 64 secured scopeid 0x7 
	inet 192.168.64.150 netmask 0xffffff00 broadcast 192.168.64.255
	status: active
`

// Measured: the same VM and command as root, 2026-12-05.
const ifconfigEn0Root = `en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=463<RXCSUM,TXCSUM,TSO4,TSO6,CHANNEL_IO>
	ether 12:0f:f3:92:83:40
	inet6 fe80::143b:7df1:e6ce:9628%en0 prefixlen 64 secured scopeid 0x7 
	inet 192.168.64.150 netmask 0xffffff00 broadcast 192.168.64.255
	status: active
`

func darwinNeti(t *testing.T, commands map[string]*mock.Command) *neti {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Commands: commands}))
	require.NoError(t, err)
	return &neti{connection: conn, platform: &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}}
}

func TestGetMacIfconfigInterfaces_Redacted(t *testing.T) {
	n := darwinNeti(t, map[string]*mock.Command{"ifconfig": {Stdout: ifconfigEn0Redacted}})
	ifaces, err := n.getMacIfconfigInterfaces()
	require.NoError(t, err)
	require.Len(t, ifaces, 1)

	// The placeholder is not the interface's address: unknown, with the reason.
	assert.Equal(t, "", ifaces[0].MACAddress)
	assert.Equal(t, "", ifaces[0].Vendor)
	assert.ErrorIs(t, ifaces[0].MACErr, ErrLinkLayerRedacted)
	// Everything else on the interface is still read.
	assert.Equal(t, 1500, ifaces[0].MTU)
	assert.Len(t, ifaces[0].IPAddresses, 2)
}

func TestGetMacIfconfigInterfaces_Root(t *testing.T) {
	n := darwinNeti(t, map[string]*mock.Command{"ifconfig": {Stdout: ifconfigEn0Root}})
	ifaces, err := n.getMacIfconfigInterfaces()
	require.NoError(t, err)
	require.Len(t, ifaces, 1)
	assert.Equal(t, "12:0f:f3:92:83:40", ifaces[0].MACAddress)
	assert.NoError(t, ifaces[0].MACErr)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

func TestWindowsNetRowsInterfaces(t *testing.T) {
	// Synthetic: the host of testdata/windows_get_net_ip_cmd.toml written as CIM
	// rows, plus an IPv6 default route and a loopback; no target showed these
	// rows.
	rows := windowsNetRows{
		ipInterfaces: []wmiquery.Row{
			{"InterfaceIndex": int32(99), "InterfaceAlias": nil, "NlMtu": int32(1500), "ConnectionState": uint8(0)},
			{"InterfaceIndex": int32(4), "InterfaceAlias": "Teredo", "NlMtu": int32(1280), "ConnectionState": uint8(0)},
			{"InterfaceIndex": int32(5), "InterfaceAlias": "Ethernet0", "NlMtu": int32(1500), "ConnectionState": uint8(1)},
			{"InterfaceIndex": int32(5), "InterfaceAlias": "Ethernet0", "NlMtu": int32(1500), "ConnectionState": uint8(1)},
			{"InterfaceIndex": int32(1), "InterfaceAlias": "Loopback", "NlMtu": int32(-1), "ConnectionState": uint8(1)},
		},
		adapters: []wmiquery.Row{
			{"InterfaceIndex": int32(5), "NetworkAddresses": []any{"005056B09AA5"}, "Virtual": false, "Hidden": false},
			{"InterfaceIndex": int32(4), "NetworkAddresses": []any{"00000000000000E0"}, "Virtual": true, "Hidden": true},
		},
		addresses: []wmiquery.Row{
			{"InterfaceIndex": int32(5), "IPAddress": "fe80::bc2b:599c:b679:ca2d%5", "PrefixLength": uint8(64)},
			{"InterfaceIndex": int32(5), "IPAddress": "192.168.5.38", "PrefixLength": uint8(24)},
			{"InterfaceIndex": int32(1), "IPAddress": "127.0.0.1", "PrefixLength": uint8(8)},
		},
		defaultRoutes: []wmiquery.Row{
			{"InterfaceIndex": int32(5), "NextHop": "192.168.5.1"},
			{"InterfaceIndex": int32(5), "NextHop": "fe80::1"},
		},
	}
	detected, err := rows.interfaces()
	require.NoError(t, err)
	interfaces := AddOrUpdateInterfaces(nil, detected)
	require.Len(t, interfaces, 3, "an interface without an alias is skipped, address families are merged")

	teredo, ethernet, loopback := interfaces[0], interfaces[1], interfaces[2]
	assert.False(t, *teredo.Active)
	assert.Empty(t, teredo.MACAddress, "a hidden adapter is not reported, as by Get-NetAdapter")
	assert.Nil(t, teredo.Virtual)

	assert.Equal(t, "00:50:56:B0:9A:A5", ethernet.MACAddress)
	assert.Equal(t, "VMware", ethernet.Vendor)
	assert.Equal(t, 1500, ethernet.MTU)
	assert.True(t, *ethernet.Active)
	assert.False(t, *ethernet.Virtual)
	require.Len(t, ethernet.IPAddresses, 2)
	assert.Equal(t, "fe80::bc2b:599c:b679:ca2d/64", ethernet.IPAddresses[0].CIDR)
	assert.Equal(t, "fe80::1", ethernet.IPAddresses[0].Gateway)
	assert.Equal(t, "192.168.5.38/24", ethernet.IPAddresses[1].CIDR)
	assert.Equal(t, "192.168.5.1", ethernet.IPAddresses[1].Gateway)

	assert.Equal(t, 4294967295, loopback.MTU)
	assert.Nil(t, loopback.Virtual, "unknown without an adapter")
	assert.Empty(t, loopback.IPAddresses[0].Gateway)

	// Synthetic: an empty answer; no target showed this.
	_, err = windowsNetRows{}.interfaces()
	assert.Error(t, err, "no interface must fall back to PowerShell")
}

func TestNeighborsFromRows(t *testing.T) {
	// Synthetic: MSFT_NetNeighbor rows with a known state, an all-zero address
	// and a state without a name; no target showed these.
	got, err := neighborsFromRows([]wmiquery.Row{
		{"IPAddress": "192.168.1.1", "LinkLayerAddress": "00-11-22-33-44-55", "InterfaceAlias": "Ethernet", "State": uint8(5)},
		{"IPAddress": "192.168.1.9", "LinkLayerAddress": "00-00-00-00-00-00", "InterfaceAlias": "Ethernet", "State": uint8(0)},
		{"IPAddress": "ff02::1", "LinkLayerAddress": nil, "InterfaceAlias": "Loopback", "State": uint8(7)},
	})
	require.NoError(t, err)
	assert.Equal(t, []Neighbor{
		{IP: "192.168.1.1", MAC: "00:11:22:33:44:55", Interface: "Ethernet", State: "reachable"},
		{IP: "192.168.1.9", Interface: "Ethernet", State: "unreachable"},
		{IP: "ff02::1", Interface: "Loopback", State: "7"},
	}, got)

	// Synthetic: a NULL state; no target showed this.
	_, err = neighborsFromRows([]wmiquery.Row{{"IPAddress": "192.168.1.1", "State": nil}})
	assert.Error(t, err, "an unread state must not read as unreachable")
}

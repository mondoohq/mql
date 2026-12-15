// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package ports

import "go.mondoo.com/mql/providers/os/resources/wmiquery"

// NativeWindowsConnections reads the classes behind Get-NetTCPConnection and
// Get-NetUDPEndpoint in this process.
func NativeWindowsConnections() (*WinConnections, error) {
	tcp, err := wmiquery.QueryNamespace(`root\StandardCimv2`,
		"SELECT LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess FROM MSFT_NetTCPConnection",
		"LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "State", "OwningProcess")
	if err != nil {
		return nil, err
	}
	udp, err := wmiquery.QueryNamespace(`root\StandardCimv2`,
		"SELECT LocalAddress, LocalPort, OwningProcess FROM MSFT_NetUDPEndpoint",
		"LocalAddress", "LocalPort", "OwningProcess")
	if err != nil {
		return nil, err
	}
	return winConnectionsFromRows(tcp, udp)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package networki

import "go.mondoo.com/mql/providers/os/resources/wmiquery"

// standardCimv2 is the namespace of the classes the NetTCPIP and NetAdapter
// cmdlets wrap. Querying them in this process returns what the cmdlets return.
const standardCimv2 = `root\StandardCimv2`

func nativeWindowsInterfaces() ([]Interface, error) {
	var (
		rows windowsNetRows
		err  error
	)
	rows.ipInterfaces, err = wmiquery.QueryNamespace(standardCimv2,
		"SELECT InterfaceIndex, InterfaceAlias, NlMtu, ConnectionState FROM MSFT_NetIPInterface",
		"InterfaceIndex", "InterfaceAlias", "NlMtu", "ConnectionState")
	if err != nil {
		return nil, err
	}
	rows.adapters, err = wmiquery.QueryNamespace(standardCimv2,
		"SELECT InterfaceIndex, NetworkAddresses, Virtual, Hidden FROM MSFT_NetAdapter",
		"InterfaceIndex", "NetworkAddresses", "Virtual", "Hidden")
	if err != nil {
		return nil, err
	}
	rows.addresses, err = wmiquery.QueryNamespace(standardCimv2,
		"SELECT InterfaceIndex, IPAddress, PrefixLength FROM MSFT_NetIPAddress",
		"InterfaceIndex", "IPAddress", "PrefixLength")
	if err != nil {
		return nil, err
	}
	rows.defaultRoutes, err = wmiquery.QueryNamespace(standardCimv2,
		"SELECT InterfaceIndex, NextHop FROM MSFT_NetRoute WHERE DestinationPrefix = '0.0.0.0/0' OR DestinationPrefix = '::/0'",
		"InterfaceIndex", "NextHop")
	if err != nil {
		return nil, err
	}
	return rows.interfaces()
}

func nativeWindowsNeighbors() ([]Neighbor, error) {
	rows, err := wmiquery.QueryNamespace(standardCimv2,
		"SELECT IPAddress, LinkLayerAddress, InterfaceAlias, State FROM MSFT_NetNeighbor",
		"IPAddress", "LinkLayerAddress", "InterfaceAlias", "State")
	if err != nil {
		return nil, err
	}
	return neighborsFromRows(rows)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ports

import (
	"fmt"

	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

// winConnectionsFromRows converts MSFT_NetTCPConnection and
// MSFT_NetUDPEndpoint rows. A number WMI did not report is an error: read as 0
// it would be a port, a state or a process that is not there.
func winConnectionsFromRows(tcp, udp []wmiquery.Row) (*WinConnections, error) {
	res := &WinConnections{TCP: make([]WinPort, 0, len(tcp)), UDP: make([]WinUDPEndpoint, 0, len(udp))}
	for _, row := range tcp {
		n, err := integers(row, "LocalPort", "RemotePort", "State", "OwningProcess")
		if err != nil {
			return nil, fmt.Errorf("MSFT_NetTCPConnection: %w", err)
		}
		res.TCP = append(res.TCP, WinPort{
			LocalAddress:  bracketIPv6(row.String("LocalAddress")),
			LocalPort:     n[0],
			RemoteAddress: bracketIPv6(row.String("RemoteAddress")),
			RemotePort:    n[1],
			State:         State(n[2]),
			OwningProcess: n[3],
		})
	}
	for _, row := range udp {
		n, err := integers(row, "LocalPort", "OwningProcess")
		if err != nil {
			return nil, fmt.Errorf("MSFT_NetUDPEndpoint: %w", err)
		}
		res.UDP = append(res.UDP, WinUDPEndpoint{
			LocalAddress:  bracketIPv6(row.String("LocalAddress")),
			LocalPort:     n[0],
			OwningProcess: n[1],
		})
	}
	return res, nil
}

func integers(row wmiquery.Row, names ...string) ([]int64, error) {
	res := make([]int64, len(names))
	for i, name := range names {
		n, ok := row.Int64(name)
		if !ok {
			return nil, fmt.Errorf("no value for %s", name)
		}
		res[i] = n
	}
	return res, nil
}

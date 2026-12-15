// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

// windowsNetRows holds the instances of the CIM classes behind
// Get-NetIPInterface, Get-NetAdapter, Get-NetIPAddress and Get-NetRoute.
type windowsNetRows struct {
	ipInterfaces  []wmiquery.Row
	adapters      []wmiquery.Row
	addresses     []wmiquery.Row
	defaultRoutes []wmiquery.Row
}

// interfaces joins the rows on the interface index, into what
// windowsInterfacesScript reports: one entry per interface and address family.
func (r windowsNetRows) interfaces() ([]Interface, error) {
	if len(r.ipInterfaces) == 0 {
		return nil, errors.New("MSFT_NetIPInterface returned no instance")
	}

	adapters := map[int64]wmiquery.Row{}
	for _, row := range r.adapters {
		// Get-NetAdapter leaves hidden adapters out.
		if hidden, _ := row.Bool("Hidden"); hidden {
			continue
		}
		if index, ok := row.Int64("InterfaceIndex"); ok {
			adapters[index] = row
		}
	}

	ips := map[int64][]IPAddress{}
	for _, row := range r.addresses {
		index, ok := row.Int64("InterfaceIndex")
		if !ok {
			continue
		}
		ip := cleanIPString(row.String("IPAddress"))
		var (
			address IPAddress
			valid   bool
		)
		if prefix, ok := row.Int64("PrefixLength"); ok {
			address, valid = NewIPWithPrefixLength(ip, int(prefix))
		} else {
			address, valid = NewIPAddress(ip)
		}
		if valid {
			ips[index] = append(ips[index], address)
		}
	}

	gateways := map[int64][]string{}
	for _, row := range r.defaultRoutes {
		index, ok := row.Int64("InterfaceIndex")
		if gateway := row.String("NextHop"); ok && gateway != "" {
			gateways[index] = append(gateways[index], gateway)
		}
	}

	res := []Interface{}
	for _, row := range r.ipInterfaces {
		name := row.String("InterfaceAlias")
		index, ok := row.Int64("InterfaceIndex")
		if name == "" || !ok {
			continue
		}
		iinterface := Interface{Name: name}
		if mtu, ok := row.Int64("NlMtu"); ok {
			// COM has no unsigned 32-bit type for CIM values: the loopback's MTU
			// of 4294967295 arrives as -1.
			iinterface.MTU = int(uint32(mtu))
		}
		if state, ok := row.Int64("ConnectionState"); ok {
			active := state != 0
			iinterface.Active = &active
		}
		if adapter, ok := adapters[index]; ok {
			if addresses, ok := adapter.Strings("NetworkAddresses"); ok && len(addresses) > 0 {
				iinterface.SetMAC(formatHexMAC(addresses[0]))
			}
			if virtual, ok := adapter.Bool("Virtual"); ok {
				iinterface.Virtual = &virtual
			}
		}
		updateWindowsNetInterface(&iinterface, ips[index], gateways[index])
		res = append(res, iinterface)
	}
	return res, nil
}

// formatHexMAC puts colons between the octets of an address written as bare
// hex digits (005056B09AA5), the form MSFT_NetAdapter reports.
func formatHexMAC(s string) string {
	if len(s)%2 != 0 || strings.ContainsAny(s, "-:") {
		return s
	}
	octets := make([]string, 0, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		octets = append(octets, s[i:i+2])
	}
	return strings.Join(octets, ":")
}

// neighborStates are the labels of MSFT_NetNeighbor.State, as Get-NetNeighbor
// prints them.
// https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/nettcpipprov/msft-netneighbor
var neighborStates = map[int64]string{
	0: "Unreachable",
	1: "Incomplete",
	2: "Probe",
	3: "Delay",
	4: "Stale",
	5: "Reachable",
	6: "Permanent",
}

// neighborsFromRows converts MSFT_NetNeighbor rows.
func neighborsFromRows(rows []wmiquery.Row) ([]Neighbor, error) {
	entries := make([]winNeighborEntry, 0, len(rows))
	for _, row := range rows {
		code, ok := row.Int64("State")
		if !ok {
			return nil, fmt.Errorf("MSFT_NetNeighbor reported no state for %q", row.String("IPAddress"))
		}
		state, ok := neighborStates[code]
		if !ok {
			state = strconv.FormatInt(code, 10)
		}
		entries = append(entries, winNeighborEntry{
			IP:        row.String("IPAddress"),
			MAC:       row.String("LinkLayerAddress"),
			Interface: row.String("InterfaceAlias"),
			State:     state,
		})
	}
	return windowsNeighbors(entries), nil
}

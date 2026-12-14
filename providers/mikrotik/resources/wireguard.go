// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// --- interface.wireguard ---

// wireguardInterfaceArgs maps an `/interface/wireguard` row. The interface's
// private key is in the row and is never read.
func wireguardInterfaceArgs(row map[string]string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":       llx.StringData("mikrotik.interface.wireguard/" + row["name"]),
		"name":       llx.StringData(row["name"]),
		"listenPort": intField(row, "listen-port"),
		"publicKey":  stringField(row, "public-key"),
		"mtu":        intField(row, "mtu"),
		"running":    boolField(row, "running"),
		"disabled":   boolField(row, "disabled"),
		"comment":    llx.StringData(row["comment"]),
	}
}

func newMikrotikWireguardInterface(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	return CreateResource(runtime, "mikrotik.interface.wireguard", wireguardInterfaceArgs(row))
}

func (r *mqlMikrotik) wireguardInterfaces() ([]any, error) {
	// /interface/wireguard exists from RouterOS 7; PrintOptional turns its
	// absence on RouterOS 6 into an empty list.
	rows, err := mikrotikConn(r.MqlRuntime).PrintOptional("/interface/wireguard")
	if err != nil {
		return nil, err
	}
	return buildList(r.MqlRuntime, rows, newMikrotikWireguardInterface)
}

func (r *mqlMikrotikInterfaceWireguard) peers() ([]any, error) {
	rows, err := mikrotikConn(r.MqlRuntime).PrintOptional("/interface/wireguard/peers")
	if err != nil {
		return nil, err
	}
	return buildList(r.MqlRuntime, wireguardPeerRows(rows, r.Name.Data), newMikrotikWireguardPeer)
}

// --- interface.wireguard.peer ---

type mqlMikrotikInterfaceWireguardPeerInternal struct {
	cacheInterface string
}

// wireguardPeerArgs maps an `/interface/wireguard/peers` row. The preshared
// key and the private key RouterOS keeps for generated client configurations
// are in the row; only whether each is set is reported.
func wireguardPeerArgs(row map[string]string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                llx.StringData(rowID("mikrotik.interface.wireguard.peer/", row, row["interface"], row["public-key"])),
		"name":                stringField(row, "name"),
		"publicKey":           llx.StringData(row["public-key"]),
		"hasPresharedKey":     presenceField(row, "preshared-key"),
		"hasPrivateKey":       presenceField(row, "private-key"),
		"endpointAddress":     llx.StringData(row["endpoint-address"]),
		"endpointPort":        intField(row, "endpoint-port"),
		"allowedAddress":      listField(row, "allowed-address"),
		"persistentKeepalive": stringField(row, "persistent-keepalive"),
		"disabled":            boolField(row, "disabled"),
		"dynamic":             boolField(row, "dynamic"),
		"comment":             llx.StringData(row["comment"]),
	}
}

func newMikrotikWireguardPeer(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "mikrotik.interface.wireguard.peer", wireguardPeerArgs(row))
	if err != nil {
		return nil, err
	}
	res.(*mqlMikrotikInterfaceWireguardPeer).cacheInterface = row["interface"]
	return res, nil
}

// wireguardPeerRows returns the `/interface/wireguard/peers` rows that belong
// to the named interface.
func wireguardPeerRows(rows []map[string]string, iface string) []map[string]string {
	out := []map[string]string{}
	for _, row := range rows {
		if row["interface"] == iface {
			out = append(out, row)
		}
	}
	return out
}

func (r *mqlMikrotik) wireguardPeers() ([]any, error) {
	rows, err := mikrotikConn(r.MqlRuntime).PrintOptional("/interface/wireguard/peers")
	if err != nil {
		return nil, err
	}
	return buildList(r.MqlRuntime, rows, newMikrotikWireguardPeer)
}

// compute_interface resolves the peer's interface in the cached `/interface/wireguard`
// list.
func (r *mqlMikrotikInterfaceWireguardPeer) compute_interface() (*mqlMikrotikInterfaceWireguard, error) {
	if r.cacheInterface != "" {
		rows, err := mikrotikConn(r.MqlRuntime).PrintOptional("/interface/wireguard")
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if row["name"] == r.cacheInterface {
				res, err := newMikrotikWireguardInterface(r.MqlRuntime, row)
				if err != nil {
					return nil, err
				}
				return res.(*mqlMikrotikInterfaceWireguard), nil
			}
		}
	}
	r.Interface.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

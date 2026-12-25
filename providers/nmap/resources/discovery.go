// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nmap/connection"
	"go.mondoo.com/mql/utils/stringx"
)

func Discover(runtime *plugin.Runtime, opts map[string]string) (*inventory.Inventory, error) {
	conn := runtime.Connection.(*connection.NmapConnection)
	if conn == nil || conn.Asset() == nil || len(conn.Asset().Connections) == 0 {
		return nil, nil
	}

	conf := conn.Asset().Connections[0]
	targets := handleTargets(conf.Discover.Targets)
	if !stringx.ContainsAnyOf(targets, connection.DiscoveryHosts, connection.DiscoveryAll, connection.DiscoveryAuto) {
		return nil, nil
	}

	// we only need to discover when networks are specified
	networkValue, ok := conf.Options["networks"]
	if !ok || networkValue == "" {
		return nil, nil
	}
	networks := splitNetworks(networkValue)
	assetList := []*inventory.Asset{}

	for i := range networks {
		network := networks[i]

		targetResource, err := runtime.CreateResource(runtime, "nmap.network", map[string]*llx.RawData{
			"target": llx.StringData(network),
		})
		if err != nil {
			return nil, err
		}
		target := targetResource.(*mqlNmapNetwork)
		found := target.GetHosts()
		if found.Error != nil {
			log.Error().Err(found.Error).Str("network", network).Msg("nmap> could not scan the network")
			continue
		}
		hosts := found.Data
		if len(hosts) == 0 {
			log.Warn().Str("network", network).Any("warnings", target.Warnings.Data).Msg("nmap> found no hosts on the network")
		}
		for i := range hosts {
			entry := hosts[i]
			host := entry.(*mqlNmapHost)

			assetList = append(assetList, discoveredHostAsset(conf, host.GetName().Data))
		}
	}

	in := &inventory.Inventory{Spec: &inventory.InventorySpec{
		Assets: assetList,
	}}
	return in, nil
}

// discoveredHostAsset builds the asset for a host found on a scanned network.
// The child connection searches for that host, the same as
// `nmap host <target>`, so the asset is detected as nmap-host, gets a
// platform id of its own, and nmap.host resolves without an argument.
func discoveredHostAsset(conf *inventory.Config, name string) *inventory.Asset {
	childOpts := map[string]string{
		"search": "host",
	}
	if ports, ok := conf.Options["ports"]; ok && ports != "" {
		childOpts["ports"] = ports
	}

	return &inventory.Asset{
		Name: name,
		Connections: []*inventory.Config{
			{
				Type:        "nmap",
				Host:        name,
				Credentials: conf.Credentials,
				Options:     childOpts,
			},
		},
	}
}

// splitNetworks parses the comma-separated "networks" discovery option into
// individual scan targets, trimming surrounding whitespace and dropping empty
// entries so a value like "10.0.0.0/24, 10.0.1.0/24" does not yield a target
// with a leading space (which nmap rejects).
func splitNetworks(value string) []string {
	parts := strings.Split(value, ",")
	networks := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			networks = append(networks, trimmed)
		}
	}
	return networks
}

func handleTargets(targets []string) []string {
	if stringx.Contains(targets, connection.DiscoveryAll) {
		return []string{
			connection.DiscoveryHosts,
		}
	}
	return targets
}

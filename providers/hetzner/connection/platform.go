// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"strconv"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Discovery targets. "all" expands to every specific child-asset type the
// provider can split a project into; "auto", the default, to all of them but
// servers.
const (
	DiscoveryAuto          = "auto"
	DiscoveryAll           = "all"
	DiscoveryFirewalls     = "firewalls"
	DiscoveryLoadBalancers = "loadbalancers"
	DiscoveryStorageBoxes  = "storageboxes"
	DiscoveryServers       = "servers"
)

// DiscoveryAutoTargets returns the targets "auto" expands to.
func DiscoveryAutoTargets() []string {
	return []string{
		DiscoveryFirewalls,
		DiscoveryLoadBalancers,
		DiscoveryStorageBoxes,
	}
}

// DiscoveryAllTargets returns the targets "all" expands to.
func DiscoveryAllTargets() []string {
	return append([]string{DiscoveryServers}, DiscoveryAutoTargets()...)
}

// Connection options that scope a connection to a single discovered
// sub-asset. When set, the connection represents that specific resource
// (not the whole project), and the matching singular MQL resource
// (e.g. hetzner.firewall) binds to it. The value is the resource's
// numeric id as a string.
const (
	OptionFirewall     = "firewall"
	OptionLoadBalancer = "loadbalancer"
	OptionStorageBox   = "storagebox"
	OptionServer       = "server"
)

func childPlatform(name, segment string) *inventory.Platform {
	p := &inventory.Platform{
		TechnologyUrlSegments: []string{"cloud", "hetzner", segment},
	}
	PlatformByName(name).Apply(p)
	return p
}

// FirewallPlatform is a single Hetzner Cloud firewall.
func FirewallPlatform() *inventory.Platform {
	return childPlatform("hetzner-firewall", "firewall")
}

// LoadBalancerPlatform is a single Hetzner Cloud load balancer.
func LoadBalancerPlatform() *inventory.Platform {
	return childPlatform("hetzner-loadbalancer", "loadbalancer")
}

// StorageBoxPlatform is a single Hetzner Storage Box.
func StorageBoxPlatform() *inventory.Platform {
	return childPlatform("hetzner-storagebox", "storagebox")
}

// ServerPlatform is a single Hetzner Cloud server.
func ServerPlatform() *inventory.Platform {
	return childPlatform("hetzner-server", "server")
}

// NewFirewallIdentifier builds the platform id for a firewall, anchored
// on the project identifier so it stays stable and unique per project.
func (c *HetznerConnection) NewFirewallIdentifier(id string) string {
	return c.Identifier() + "/firewall/" + id
}

// NewLoadBalancerIdentifier builds the platform id for a load balancer,
// anchored on the project identifier.
func (c *HetznerConnection) NewLoadBalancerIdentifier(id string) string {
	return c.Identifier() + "/loadbalancer/" + id
}

// NewStorageBoxIdentifier builds the platform id for a Storage Box,
// anchored on the project identifier.
func (c *HetznerConnection) NewStorageBoxIdentifier(id string) string {
	return c.Identifier() + "/storagebox/" + id
}

// NewServerIdentifier builds the platform id for a server, anchored on the
// project identifier.
func (c *HetznerConnection) NewServerIdentifier(id string) string {
	return c.Identifier() + "/server/" + id
}

// SubAssetPlatform reports the specific platform, platform id, and asset
// name when this connection is scoped to a single discovered sub-asset.
// Discovery names the asset after the resource; here only the id is known,
// so the id is the name. The platform already says what kind of resource it
// is. It returns (nil, "", "") for a plain project connection.
func (c *HetznerConnection) SubAssetPlatform() (*inventory.Platform, string, string) {
	opts := c.Conf.Options
	if id := opts[OptionFirewall]; id != "" {
		return FirewallPlatform(), c.NewFirewallIdentifier(id), id
	}
	if id := opts[OptionLoadBalancer]; id != "" {
		return LoadBalancerPlatform(), c.NewLoadBalancerIdentifier(id), id
	}
	if id := opts[OptionStorageBox]; id != "" {
		return StorageBoxPlatform(), c.NewStorageBoxIdentifier(id), id
	}
	if id := opts[OptionServer]; id != "" {
		return ServerPlatform(), c.NewServerIdentifier(id), id
	}
	return nil, "", ""
}

// AssetID parses the numeric resource id stored under the given option
// key. Returns (0, false) when the option is unset or not an integer.
func AssetID(conf *inventory.Config, key string) (int64, bool) {
	if conf == nil {
		return 0, false
	}
	s := conf.Options[key]
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

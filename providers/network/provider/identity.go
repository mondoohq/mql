// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/network/connection"
)

// Platform ids of the outside assets. A domain is keyed by its
// name, a host by its address. A host also carries host/<address>, the id
// address targets have always had, so an existing address asset keeps its
// identity. A domain never carries host/<name>: that id belongs to the hosts
// scanned by name before domains existed, and a domain must not take them over.
const (
	platformIDPrefix          = "//platformid.api.mondoo.app/runtime/network/"
	domainPlatformIDPrefix    = platformIDPrefix + "domain/"
	namespacePlatformIDPrefix = platformIDPrefix + "domain-namespace/"
	ipPlatformIDPrefix        = platformIDPrefix + "ip/"
	hostPlatformIDPrefix      = platformIDPrefix + "host/"
)

// Discovery targets of a domain.
const (
	DiscoveryAuto  = "auto"
	DiscoveryAll   = "all"
	DiscoveryHosts = "hosts"
)

// resolveTimeout bounds the lookup of a domain's addresses.
const resolveTimeout = 10 * time.Second

// lookupAddrs resolves a name. Swapped in tests.
var lookupAddrs = func(ctx context.Context, name string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, name)
}

// canonicalAddress returns the address in canonical form (an IPv4-mapped IPv6
// address as IPv4, IPv6 compressed and without a zone) and whether target is an
// address at all.
func canonicalAddress(target string) (string, bool) {
	addr, err := netip.ParseAddr(strings.Trim(target, "[]"))
	if err != nil {
		return "", false
	}
	return addr.Unmap().WithZone("").String(), true
}

// canonicalName lowercases a DNS name and drops its root dot.
func canonicalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func hostPlatformIDs(address string) []string {
	return []string{ipPlatformIDPrefix + address, hostPlatformIDPrefix + address}
}

func domainPlatformIDs(name string) []string {
	return []string{domainPlatformIDPrefix + name}
}

func platformFor(name string) *inventory.Platform {
	platform := &inventory.Platform{
		TechnologyUrlSegments: []string{"network", name},
	}
	if pi, ok := PlatformByName(name); ok {
		pi.Apply(platform)
	}
	return platform
}

// hostAsset is the host of an address.
func hostAsset(address string) *inventory.Asset {
	return &inventory.Asset{
		Name:        address,
		PlatformIds: hostPlatformIDs(address),
		Platform:    platformFor("host"),
		Labels:      map[string]string{},
	}
}

// domainAsset is the asset of a domain, without connections.
func domainAsset(name string) *inventory.Asset {
	return &inventory.Asset{
		Name:        name,
		Fqdn:        name,
		PlatformIds: domainPlatformIDs(name),
		Platform:    platformFor("domain"),
		Labels:      map[string]string{},
	}
}

// namespaceAsset is the domain namespace (the registrable eTLD+1) of a name,
// or nil when the name has none.
func namespaceAsset(name string) *inventory.Asset {
	root, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil || root == "" {
		return nil
	}
	return &inventory.Asset{
		Name:        root,
		Fqdn:        root,
		PlatformIds: []string{namespacePlatformIDPrefix + root},
		Platform:    platformFor("domain-namespace"),
		Labels:      map[string]string{},
	}
}

// discoversHosts says whether the connection's discovery asks for the hosts of
// a domain. No discovery configured means auto.
func discoversHosts(conf *inventory.Config) bool {
	if conf.Discover == nil || len(conf.Discover.Targets) == 0 {
		return true
	}
	return slices.ContainsFunc(conf.Discover.Targets, func(t string) bool {
		return t == DiscoveryAuto || t == DiscoveryAll || t == DiscoveryHosts
	})
}

// resolveAddresses returns the distinct canonical addresses a name resolves
// to, sorted. A name that does not resolve has none.
func resolveAddresses(ctx context.Context, name string) []string {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	ips, err := lookupAddrs(ctx, name)
	if err != nil {
		return nil
	}
	var out []string
	for _, ip := range ips {
		if a, ok := canonicalAddress(ip.IP.String()); ok {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// discoverHosts builds one host per address the domain resolves to. Each is
// probed for the domain: its connection dials the address and sends the domain
// as SNI and Host. Each host relates to the domain, and the domain to each host
// (resolves-to), so the edge reaches the platform even when the host is
// scanned elsewhere.
func discoverHosts(domain *inventory.Asset, conf *inventory.Config, parentConnID uint32, addresses []string) []*inventory.Asset {
	stub := domainAsset(domain.Name)
	hosts := make([]*inventory.Asset, 0, len(addresses))
	for _, address := range addresses {
		host := hostAsset(address)
		hostConf := conf.Clone(inventory.WithoutDiscovery(), inventory.WithParentConnectionId(parentConnID))
		hostConf.Host = address
		if hostConf.Options == nil {
			hostConf.Options = map[string]string{}
		}
		hostConf.Options[connection.OPTION_SERVER_NAME] = domain.Name
		host.Connections = []*inventory.Config{hostConf}
		host.RelatedAssets = []*inventory.Asset{stub}
		hosts = append(hosts, host)

		domain.RelatedAssets = append(domain.RelatedAssets, hostAsset(address))
	}
	return hosts
}

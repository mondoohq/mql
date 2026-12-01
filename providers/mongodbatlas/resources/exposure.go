// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"net"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// publicEndpoint reports whether a deployment has a public endpoint, and
// whether that can be told. Atlas publishes the standard SRV connection string
// for the public endpoint, so its presence answers the question. While the
// deployment is still being created the string is absent for a different
// reason, so the answer is unknown.
func publicEndpoint(standardSrv, stateName string) (public bool, known bool) {
	if standardSrv != "" {
		return true, true
	}
	if strings.EqualFold(stateName, "CREATING") {
		return false, false
	}
	return false, true
}

// accessListAdmitsInternet reports whether a project IP access list lets the
// internet reach the project's deployments. Atlas admits a client only when an
// entry matches it, so an empty list admits no one. Entries are CIDR blocks or
// single addresses; AWS security group entries match only traffic over a
// peered VPC and are not counted.
func accessListAdmitsInternet(entries []string) bool {
	var spans4, spans6 []addrSpan
	for _, e := range entries {
		span, v4, ok := sourceSpan(e)
		switch {
		case !ok:
		case v4:
			spans4 = append(spans4, span)
		default:
			spans6 = append(spans6, span)
		}
	}
	return spansAdmitInternet(spans4, spans6)
}

// projectAccessListSources reads the address of every project IP access list
// entry: its CIDR block, or its single address when it has no CIDR block.
func projectAccessListSources(runtime *plugin.Runtime) ([]string, error) {
	rootRes, err := NewResource(runtime, "mongodbatlas", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := rootRes.(*mqlMongodbatlas).GetIpAccessList()
	if list.Error != nil {
		return nil, list.Error
	}
	out := []string{}
	for _, it := range list.Data {
		e, ok := it.(*mqlMongodbatlasNetworkAccessEntry)
		if !ok {
			continue
		}
		if v := e.CidrBlock.Data; v != "" {
			out = append(out, v)
		} else if v := e.IpAddress.Data; v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

// deploymentInternetReachable answers internetReachable for a deployment with
// the given public endpoint state, reading the project IP access list only
// when the deployment has a public endpoint.
func deploymentInternetReachable(runtime *plugin.Runtime, standardSrv, stateName string, state *plugin.State) (bool, error) {
	public, known := publicEndpoint(standardSrv, stateName)
	if !known {
		*state = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if !public {
		return false, nil
	}
	sources, err := projectAccessListSources(runtime)
	if err != nil {
		return false, err
	}
	return accessListAdmitsInternet(sources), nil
}

func (r *mqlMongodbatlasCluster) publicNetworkAccess() (bool, error) {
	public, known := publicEndpoint(r.StandardSrvConnectionString.Data, r.StateName.Data)
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return public, nil
}

func (r *mqlMongodbatlasCluster) internetReachable() (bool, error) {
	return deploymentInternetReachable(r.MqlRuntime, r.StandardSrvConnectionString.Data, r.StateName.Data, &r.InternetReachable.State)
}

func (r *mqlMongodbatlasFlexCluster) publicNetworkAccess() (bool, error) {
	public, known := publicEndpoint(r.StandardSrvConnectionString.Data, r.StateName.Data)
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return public, nil
}

func (r *mqlMongodbatlasFlexCluster) internetReachable() (bool, error) {
	return deploymentInternetReachable(r.MqlRuntime, r.StandardSrvConnectionString.Data, r.StateName.Data, &r.InternetReachable.State)
}

// sourceSpan converts a single address or a CIDR range to the span it covers
// and reports its family. A single IPv6 address is widened to its /64, the
// unit IPv6 spans count in.
func sourceSpan(entry string) (addrSpan, bool, bool) {
	entry = strings.TrimSpace(entry)
	if strings.Contains(entry, "/") {
		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return addrSpan{}, false, false
		}
		return ipNetSpan(*n)
	}
	ip := net.ParseIP(entry)
	if ip == nil {
		return addrSpan{}, false, false
	}
	if v4 := ip.To4(); v4 != nil {
		return ipNetSpan(net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
	}
	return ipNetSpan(net.IPNet{IP: ip, Mask: net.CIDRMask(64, 128)})
}

// addrSpan is an inclusive range of addresses. IPv4 spans hold the 32-bit
// address; IPv6 spans hold the top 64 bits, so one unit is a /64.
type addrSpan struct{ lo, hi uint64 }

// spansAdmitInternet reports whether IPv4 and IPv6 address spans, taken
// together, admit a large part of the internet in either address family.
//
// 0.0.0.0/0 and ::/0 are the common case, but 0.0.0.0/1 plus 128.0.0.0/1,
// 2000::/3, or 256 adjacent /8s admit every internet host just the same, and so
// does a list of many narrow ranges whose union covers most of the address
// space. The verdict therefore depends on the union of the ranges, not on how
// they are written. A family is open when that union, restricted to the space
// internet hosts send from (IPv4 outside 224.0.0.0/3, IPv6 inside 2000::/3),
// either:
//
//   - contains an aligned IPv4 /7 or IPv6 /11, the next size up from the blocks
//     IANA allocates to the regional registries, or
//   - covers at least half of that space, however it is scattered.
//
// Private ranges never qualify on the first test: 10.0.0.0/8 is not a /7, and
// fc00::/7 lies outside 2000::/3. IPv6 ranges longer than /64 are ignored, since
// no realistic number of them adds up to either threshold, and so are IPv4
// ranges written as IPv4-mapped IPv6.
func spansAdmitInternet(spans4, spans6 []addrSpan) bool {
	return ipv4InternetSpace.admittedBy(spans4) || ipv6InternetSpace.admittedBy(spans6)
}

// ipNetSpan converts a network to the span it covers and reports its family.
// It reports false for an IPv6 network longer than /64, an IPv4-mapped IPv6
// network, or a malformed mask.
func ipNetSpan(n net.IPNet) (addrSpan, bool, bool) {
	ones, bits := n.Mask.Size()
	switch bits {
	case 32:
		ip := n.IP.Mask(n.Mask).To4()
		if ip == nil {
			return addrSpan{}, false, false
		}
		lo := uint64(ip[0])<<24 | uint64(ip[1])<<16 | uint64(ip[2])<<8 | uint64(ip[3])
		return addrSpan{lo, lo + (uint64(1) << (32 - ones)) - 1}, true, true
	case 128:
		ip := n.IP.Mask(n.Mask)
		if len(ip) != net.IPv6len || n.IP.To4() != nil || ones > 64 {
			return addrSpan{}, false, false
		}
		if ones == 0 {
			return addrSpan{0, ^uint64(0)}, false, true
		}
		var lo uint64
		for _, x := range ip[:8] {
			lo = lo<<8 | uint64(x)
		}
		return addrSpan{lo, lo + (uint64(1) << (64 - ones)) - 1}, false, true
	}
	return addrSpan{}, false, false
}

// mergeSpans returns the union of spans as sorted, disjoint, non-adjacent spans.
func mergeSpans(spans []addrSpan) []addrSpan {
	sorted := slices.Clone(spans)
	slices.SortFunc(sorted, func(a, b addrSpan) int { return cmp.Compare(a.lo, b.lo) })
	out := []addrSpan{}
	for _, sp := range sorted {
		if n := len(out); n > 0 && (sp.lo <= out[n-1].hi || sp.lo-out[n-1].hi == 1) {
			out[n-1].hi = max(out[n-1].hi, sp.hi)
			continue
		}
		out = append(out, sp)
	}
	return out
}

// internetSpace is the part of an address family internet hosts send from, in
// addrSpan units, with the block size whose presence alone counts as open.
type internetSpace struct {
	lo, hi uint64
	block  uint64
}

var (
	// IPv4 outside 224.0.0.0/3 (multicast plus the reserved 240.0.0.0/4); the
	// block is a /7.
	ipv4InternetSpace = internetSpace{lo: 0, hi: 224<<24 - 1, block: 1 << 25}
	// IPv6 2000::/3, the space routed on the internet, in /64 units; the block
	// is a /11.
	ipv6InternetSpace = internetSpace{lo: 0x2000 << 48, hi: 0x3fff_ffff_ffff_ffff, block: 1 << 53}
)

// admittedBy reports whether the union of spans opens this space to the
// internet: it contains an aligned block, or covers at least half the space.
func (s internetSpace) admittedBy(spans []addrSpan) bool {
	var total uint64
	for _, sp := range mergeSpans(spans) {
		lo, hi := max(sp.lo, s.lo), min(sp.hi, s.hi)
		if lo > hi {
			continue
		}
		total += hi - lo + 1
		// s.lo is block-aligned, so the first aligned block at or after lo
		// starts here.
		start := (lo + s.block - 1) / s.block * s.block
		if start <= hi && hi-start >= s.block-1 {
			return true
		}
	}
	return total >= (s.hi-s.lo+1)/2
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"net"
	"slices"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// allowListOpen reports whether a project's IP allow list admits the internet.
// Neon applies no restriction when the list is empty, so an empty list is open,
// and so is a list whose entries together cover the internet (see
// sourcesAdmitInternet).
func allowListOpen(entries []string) bool {
	return len(entries) == 0 || sourcesAdmitInternet(entries)
}

// sourcesAdmitInternet reports whether Neon allow-list entries, taken together,
// admit a large part of the internet in either address family. Neon accepts a
// single address, a CIDR range, or an inclusive range written as `first-last`.
// Entries that do not parse are skipped, since Neon admits nothing through them.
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
func sourcesAdmitInternet(entries []string) bool {
	var spans4, spans6 []addrSpan
	for _, e := range entries {
		span, v4, ok := allowEntrySpan(e)
		switch {
		case !ok:
		case v4:
			spans4 = append(spans4, span)
		default:
			spans6 = append(spans6, span)
		}
	}
	return ipv4InternetSpace.admittedBy(spans4) || ipv6InternetSpace.admittedBy(spans6)
}

// allowEntrySpan converts one Neon allow-list entry to the span it covers and
// reports its family.
func allowEntrySpan(entry string) (addrSpan, bool, bool) {
	entry = strings.TrimSpace(entry)
	if strings.Contains(entry, "/") {
		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return addrSpan{}, false, false
		}
		return ipNetSpan(*n)
	}
	if first, last, found := strings.Cut(entry, "-"); found {
		lo, loV4, ok := ipSpan(strings.TrimSpace(first))
		if !ok {
			return addrSpan{}, false, false
		}
		hi, hiV4, ok := ipSpan(strings.TrimSpace(last))
		if !ok || loV4 != hiV4 || hi.lo < lo.lo {
			return addrSpan{}, false, false
		}
		return addrSpan{lo.lo, hi.hi}, loV4, true
	}
	return ipSpan(entry)
}

// ipSpan converts a single address to the span of its host network.
func ipSpan(s string) (addrSpan, bool, bool) {
	ip := net.ParseIP(s)
	if ip == nil {
		return addrSpan{}, false, false
	}
	if v4 := ip.To4(); v4 != nil {
		return ipNetSpan(net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
	}
	// A single IPv6 host is narrower than the /64 unit spans count in; widen
	// it to its /64 so it still has a place in the union.
	return ipNetSpan(net.IPNet{IP: ip, Mask: net.CIDRMask(64, 128)})
}

// endpointInternetReachable reports whether a compute endpoint accepts
// connections from the internet: the project does not block public
// connections, the endpoint has a host and is not disabled, and the allow list
// admits the internet for the endpoint's branch. An allow list that applies to
// protected branches only leaves every other branch open.
func endpointInternetReachable(publicAccess, disabled bool, allowedIps []string, protectedOnly, branchProtected bool) bool {
	if !publicAccess || disabled {
		return false
	}
	if protectedOnly && !branchProtected {
		return true
	}
	return allowListOpen(allowedIps)
}

// publicNetworkAccess reports whether the project accepts connections from the
// public internet at all, which is the negation of blockPublicConnections.
func (p *mqlNeonProject) publicNetworkAccess() (bool, error) {
	block := p.GetBlockPublicConnections()
	if block.Error != nil {
		return false, block.Error
	}
	return !block.Data, nil
}

// internetReachable reports whether any branch of the project is reachable
// from the internet. When the allow list applies to protected branches only and
// does not itself admit the internet, the answer depends on whether the
// project has a branch that is not protected.
func (p *mqlNeonProject) internetReachable() (bool, error) {
	public, err := p.publicNetworkAccess()
	if err != nil || !public {
		return false, err
	}
	ips, err := projectAllowedIps(p)
	if err != nil {
		return false, err
	}
	if allowListOpen(ips) {
		return true, nil
	}
	protectedOnly := p.GetAllowedIpsProtectedBranchesOnly()
	if protectedOnly.Error != nil {
		return false, protectedOnly.Error
	}
	if !protectedOnly.Data {
		return false, nil
	}
	branches := p.GetBranches()
	if branches.Error != nil {
		return false, branches.Error
	}
	for _, it := range branches.Data {
		if b, ok := it.(*mqlNeonBranch); ok && !b.Protected.Data {
			return true, nil
		}
	}
	return false, nil
}

func projectAllowedIps(p *mqlNeonProject) ([]string, error) {
	list := p.GetAllowedIps()
	if list.Error != nil {
		return nil, list.Error
	}
	ips := make([]string, 0, len(list.Data))
	for _, v := range list.Data {
		if s, ok := v.(string); ok {
			ips = append(ips, s)
		}
	}
	return ips, nil
}

// publicNetworkAccess reports whether the endpoint has a public host and its
// project accepts connections from the public internet.
func (e *mqlNeonEndpoint) publicNetworkAccess() (bool, error) {
	project, err := projectByID(e.MqlRuntime, e.cacheProjectID)
	if err != nil {
		return false, err
	}
	if project == nil {
		e.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	public, err := project.publicNetworkAccess()
	if err != nil {
		return false, err
	}
	return public && e.Host.Data != "", nil
}

// internetReachable reports whether the endpoint accepts connections from the
// internet. See endpointInternetReachable.
func (e *mqlNeonEndpoint) internetReachable() (bool, error) {
	project, err := projectByID(e.MqlRuntime, e.cacheProjectID)
	if err != nil {
		return false, err
	}
	if project == nil {
		e.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	public, err := project.publicNetworkAccess()
	if err != nil {
		return false, err
	}
	public = public && e.Host.Data != ""
	ips, err := projectAllowedIps(project)
	if err != nil {
		return false, err
	}
	protectedOnly := project.GetAllowedIpsProtectedBranchesOnly()
	if protectedOnly.Error != nil {
		return false, protectedOnly.Error
	}

	branchProtected := false
	if public && !e.Disabled.Data && protectedOnly.Data && !allowListOpen(ips) {
		branch, err := branchByID(e.MqlRuntime, e.cacheProjectID, e.cacheBranchID)
		if err != nil {
			return false, err
		}
		if branch == nil {
			e.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
			return false, nil
		}
		branchProtected = branch.Protected.Data
	}
	return endpointInternetReachable(public, e.Disabled.Data, ips, protectedOnly.Data, branchProtected), nil
}

// addrSpan is an inclusive range of addresses. IPv4 spans hold the 32-bit
// address; IPv6 spans hold the top 64 bits, so one unit is a /64.
type addrSpan struct{ lo, hi uint64 }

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

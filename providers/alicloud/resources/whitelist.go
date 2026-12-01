// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// whitelistAllowsAllAddresses reports whether a database IP whitelist admits
// every source address, which is true as soon as one entry does.
//
// These whitelists are flat lists of entries written in several shapes, and
// every shape has its own way of saying "anywhere": the 0.0.0.0/0 block, the
// bare 0.0.0.0 the console writes for it, any other block with a zero-length
// prefix, the % wildcard, a range spanning the whole address space, and ::/0.
// Matching text rather than parsing it misses most of them: a check for the
// literal 0.0.0.0/0 catches only the first, and a check for the substring "/0"
// still misses the bare address, the wildcard and the ranges, while resting on
// the prefix length happening to be the last thing in the entry.
func whitelistAllowsAllAddresses(entries []string) bool {
	return slices.ContainsFunc(entries, whitelistEntryAllowsAllAddresses)
}

// whitelistEntryAllowsAllAddresses reports whether one whitelist entry admits
// every source address.
//
// An entry that does not parse is reported as not open. A whitelist can carry
// hostnames, security group ids, and typos, and none of those is evidence that
// the database is exposed: treating an unreadable entry as open would report an
// exposure that nobody can act on, while treating it as closed leaves the
// verdict resting only on the entries that were understood.
func whitelistEntryAllowsAllAddresses(entry string) bool {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return false
	}
	// the wildcard host these whitelists accept alongside addresses and blocks
	if entry == "%" {
		return true
	}

	// start-end range, for example 0.0.0.0-255.255.255.255
	if start, end, ok := strings.Cut(entry, "-"); ok {
		return addressRangeCoversEverything(start, end)
	}

	// CIDR block: a zero-length prefix admits every address regardless of the
	// address it is written against, so 10.0.0.0/0 is as open as 0.0.0.0/0.
	if strings.Contains(entry, "/") {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return false
		}
		return prefix.Bits() == 0
	}

	// bare address: the console writes 0.0.0.0 for "any source"
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return false
	}
	return addr.IsUnspecified()
}

// addressRangeCoversEverything reports whether a start-end whitelist range
// spans the whole address space of its family.
func addressRangeCoversEverything(startRaw, endRaw string) bool {
	start, err := netip.ParseAddr(strings.TrimSpace(startRaw))
	if err != nil {
		return false
	}
	end, err := netip.ParseAddr(strings.TrimSpace(endRaw))
	if err != nil {
		return false
	}
	if start.Is4() != end.Is4() {
		return false
	}
	if !start.IsUnspecified() {
		return false
	}
	return end == lastAddressOfFamily(start)
}

// lastAddressOfFamily returns the highest address in the family of the given
// address: 255.255.255.255 for IPv4, and the all-ones address for IPv6.
func lastAddressOfFamily(addr netip.Addr) netip.Addr {
	if addr.Is4() {
		return netip.AddrFrom4([4]byte{0xff, 0xff, 0xff, 0xff})
	}
	var full [16]byte
	for i := range full {
		full[i] = 0xff
	}
	return netip.AddrFrom16(full)
}

// resolveWhitelistAllowsAllAddresses classifies a whitelist that is itself a
// computed field, read through its resolver so the API call behind it happens
// once and is shared with anyone querying the list directly.
//
// A whitelist that could not be read is an error rather than a false: this
// field exists to fail a check, and answering "not open" for an instance nobody
// could read would let exactly the instance in question pass it.
func resolveWhitelistAllowsAllAddresses(field *plugin.TValue[[]any]) (bool, error) {
	if field.Error != nil {
		return false, field.Error
	}
	return whitelistAllowsAllAddresses(whitelistEntries(field.Data)), nil
}

// whitelistEntries keeps the string entries of a whitelist list field.
func whitelistEntries(data []any) []string {
	entries := make([]string, 0, len(data))
	for _, raw := range data {
		if entry, ok := raw.(string); ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

// whitelistAdmitsInternet reports whether a database IP whitelist, taken as a
// whole, admits the internet.
//
// An entry admitting every address (see whitelistAllowsAllAddresses) is the
// common case, but 0.0.0.0/1 plus 128.0.0.0/1, 2000::/3, or 256 adjacent /8s
// admit every internet host just the same, and so does a list of many narrow
// entries whose union covers most of the address space. The verdict therefore
// depends on the union of the entries, not on how they are written. A family
// is open when that union, restricted to the space internet hosts send from
// (IPv4 outside 224.0.0.0/3, IPv6 inside 2000::/3), either:
//
//   - contains an aligned IPv4 /7 or IPv6 /11, the next size up from the blocks
//     IANA allocates to the regional registries, or
//   - covers at least half of that space, however it is scattered.
//
// Private ranges never qualify on the first test: 10.0.0.0/8 is not a /7, and
// fc00::/7 lies outside 2000::/3. IPv6 blocks longer than /64 are ignored, since
// no realistic number of them adds up to either threshold, and so are IPv4
// blocks written as IPv4-mapped IPv6. Entries that do not parse are ignored.
func whitelistAdmitsInternet(entries []string) bool {
	if whitelistAllowsAllAddresses(entries) {
		return true
	}
	var spans4, spans6 []addrSpan
	for _, entry := range entries {
		span, v4, ok := whitelistEntrySpan(entry)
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

// whitelistEntrySpan converts one whitelist entry (an address, a CIDR block, or
// a start-end range) to the span it covers and reports its family. ok is false
// for an entry that does not parse or that whitelistAdmitsInternet ignores.
func whitelistEntrySpan(entry string) (span addrSpan, v4 bool, ok bool) {
	entry = strings.TrimSpace(entry)
	if startRaw, endRaw, isRange := strings.Cut(entry, "-"); isRange {
		start, err := netip.ParseAddr(strings.TrimSpace(startRaw))
		if err != nil {
			return addrSpan{}, false, false
		}
		end, err := netip.ParseAddr(strings.TrimSpace(endRaw))
		if err != nil || start.Is4() != end.Is4() || start.Is4In6() || end.Is4In6() || end.Less(start) {
			return addrSpan{}, false, false
		}
		return addrSpan{addrHigh64(start), addrHigh64(end)}, start.Is4(), true
	}
	var prefix netip.Prefix
	if strings.Contains(entry, "/") {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return addrSpan{}, false, false
		}
		prefix = p
	} else {
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return addrSpan{}, false, false
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	return prefixSpan(prefix)
}

// prefixSpan converts a CIDR block to the span it covers and reports its
// family. It reports false for an IPv6 block longer than /64 or an IPv4-mapped
// IPv6 block.
func prefixSpan(p netip.Prefix) (addrSpan, bool, bool) {
	p = p.Masked()
	addr, bits := p.Addr(), p.Bits()
	switch {
	case !addr.IsValid() || bits < 0:
		return addrSpan{}, false, false
	case addr.Is4():
		lo := addrHigh64(addr)
		return addrSpan{lo, lo + (uint64(1) << (32 - bits)) - 1}, true, true
	case addr.Is4In6() || bits > 64:
		return addrSpan{}, false, false
	case bits == 0:
		return addrSpan{0, ^uint64(0)}, false, true
	}
	lo := addrHigh64(addr)
	return addrSpan{lo, lo + (uint64(1) << (64 - bits)) - 1}, false, true
}

// addrHigh64 returns an IPv4 address as its 32-bit value, and an IPv6 address
// as its top 64 bits, the units addrSpan counts in.
func addrHigh64(addr netip.Addr) uint64 {
	if addr.Is4() {
		b := addr.As4()
		return uint64(binary.BigEndian.Uint32(b[:]))
	}
	b := addr.As16()
	return binary.BigEndian.Uint64(b[:8])
}

// addrSpan is an inclusive range of addresses. IPv4 spans hold the 32-bit
// address; IPv6 spans hold the top 64 bits, so one unit is a /64.
type addrSpan struct{ lo, hi uint64 }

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

// whitelistAllowsAllAddresses reports whether the RDS instance whitelist admits
// every source address.
func (r *mqlAlicloudRdsInstance) whitelistAllowsAllAddresses() (bool, error) {
	return resolveWhitelistAllowsAllAddresses(r.GetSecurityIPList())
}

// whitelistAllowsAllAddresses reports whether the Redis instance whitelist
// admits every source address.
func (r *mqlAlicloudRedisInstance) whitelistAllowsAllAddresses() (bool, error) {
	return resolveWhitelistAllowsAllAddresses(r.GetSecurityIPList())
}

// whitelistAllowsAllAddresses reports whether the MongoDB instance whitelist
// admits every source address.
func (r *mqlAlicloudMongodbInstance) whitelistAllowsAllAddresses() (bool, error) {
	return resolveWhitelistAllowsAllAddresses(r.GetSecurityIPList())
}

// whitelistAllowsAllAddresses reports whether the PolarDB cluster whitelist or
// any project whitelist admits every source address. Either one admitting all
// sources is enough to expose the cluster.
func (r *mqlAlicloudPolardbCluster) whitelistAllowsAllAddresses() (bool, error) {
	open, err := resolveWhitelistAllowsAllAddresses(r.GetAccessWhitelist())
	if err != nil || open {
		return open, err
	}
	return resolveWhitelistAllowsAllAddresses(r.GetProjectAccessWhitelist())
}

// whitelistAllowsAllAddresses reports whether the Elasticsearch public endpoint
// whitelist admits every source address. The VPC and Kibana whitelists are
// separate fields and are not read here.
func (r *mqlAlicloudEsInstance) whitelistAllowsAllAddresses() (bool, error) {
	return resolveWhitelistAllowsAllAddresses(r.GetPublicIpWhitelist())
}

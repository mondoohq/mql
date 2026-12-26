// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package netx answers whether a list of source addresses, as a cloud API
// returns it in a firewall rule, an allow-list or an access list, admits the
// internet.
package netx

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
)

// AddressSet is the union of the IPv4 and IPv6 addresses a list of entries
// names.
//
// IPv4 is held at full precision. IPv6 is held in /64 units: a prefix longer
// than /64 contributes nothing, since no realistic number of them adds up to
// the thresholds AdmitsInternet applies.
type AddressSet struct {
	v4 []span
	v6 []span
}

// ParseOptions changes how ParseAddressSet reads individual entries.
type ParseOptions struct {
	// UnspecifiedIsAny reads a bare unspecified address (without a prefix
	// length), in any spelling ("0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0"),
	// as every address of its family.
	//
	// The IPv4-mapped "::ffff:0.0.0.0" is the IPv4 unspecified address and
	// reads as all of IPv4.
	//
	// Some APIs accept the unspecified address as a wildcard source. Without
	// this option it is a single host, which is what it is on most APIs.
	UnspecifiedIsAny bool
}

// ParseAddressSet reads a list of address entries into an AddressSet. It
// accepts:
//
//   - CIDR prefixes, IPv4 or IPv6. Host bits are masked, so "1.2.3.4/0" is
//     0.0.0.0/0.
//   - Single addresses, read as one host.
//   - Inclusive ranges written "first-last", both of the same family.
//   - Any of these behind a "cidr:" or "ip:" label.
//   - IPv4-mapped IPv6 ("::ffff:0.0.0.0/96"), read as the IPv4 it maps.
//
// Surrounding whitespace is ignored and empty entries are skipped. Entries
// that cannot be read are returned in unparsed and left out of the set; the
// caller decides whether one of those makes the answer unknown.
func ParseAddressSet(entries []string, opts ParseOptions) (set AddressSet, unparsed []string) {
	for _, entry := range entries {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if label, rest, ok := strings.Cut(s, ":"); ok {
			switch strings.ToLower(label) {
			case "cidr", "ip":
				s = strings.TrimSpace(rest)
			}
		}
		sp, is4, ok := parseEntry(s, opts)
		switch {
		case !ok:
			unparsed = append(unparsed, entry)
		case sp == nil:
			// Parsed, but too narrow to hold (an IPv6 prefix past /64).
		case is4:
			set.v4 = append(set.v4, *sp)
		default:
			set.v6 = append(set.v6, *sp)
		}
	}
	set.v4 = mergeSpans(set.v4)
	set.v6 = mergeSpans(set.v6)
	return set, unparsed
}

// Subtract returns the addresses of s that are not in other. A deny list
// subtracted from an allow list leaves the addresses that get through.
func (s AddressSet) Subtract(other AddressSet) AddressSet {
	return AddressSet{
		v4: subtractSpans(s.v4, other.v4),
		v6: subtractSpans(s.v6, other.v6),
	}
}

// Union returns the addresses in s or in other. Rules evaluated in order use it
// to collect the sources each rule decides.
func (s AddressSet) Union(other AddressSet) AddressSet {
	return AddressSet{
		v4: mergeSpans(append(slices.Clone(s.v4), other.v4...)),
		v6: mergeSpans(append(slices.Clone(s.v6), other.v6...)),
	}
}

// Intersect returns the addresses in both s and other.
func (s AddressSet) Intersect(other AddressSet) AddressSet {
	return s.Subtract(s.Subtract(other))
}

// IsEmpty reports whether the set holds no address.
func (s AddressSet) IsEmpty() bool {
	return len(s.v4) == 0 && len(s.v6) == 0
}

// AdmitsInternet reports whether the set admits the internet in either
// address family. See AdmitsInternetIPv4 and AdmitsInternetIPv6.
func (s AddressSet) AdmitsInternet() bool {
	return s.AdmitsInternetIPv4() || s.AdmitsInternetIPv6()
}

// AdmitsInternetIPv4 reports whether the set admits the IPv4 internet.
//
// 0.0.0.0/0 is the common case, but 0.0.0.0/1 plus 128.0.0.0/1, or many
// adjacent /8s, admit every internet host just the same. So the verdict depends
// on the union of the addresses, not on how they are written. Only the space
// internet hosts send from counts: IPv4 outside 224.0.0.0/3 (multicast and the
// reserved 240.0.0.0/4). The set admits the internet when, within that space,
// it either:
//
//   - contains an aligned /7, the next size up from the blocks IANA allocates
//     to the regional registries, or
//   - covers at least half of the space, however it is scattered.
//
// Private ranges never qualify on the first test: 10.0.0.0/8 is not a /7.
func (s AddressSet) AdmitsInternetIPv4() bool {
	return ipv4InternetSpace.admittedBy(s.v4)
}

// AdmitsInternetIPv6 reports whether the set admits the IPv6 internet. It
// applies the same two tests as AdmitsInternetIPv4 to 2000::/3, the space
// routed on the internet, with an aligned /11 as the block. Unique local
// addresses (fc00::/7) lie outside that space and never qualify.
//
// Most of 2000::/3 is unallocated, so internet hosts share about one percent
// of it. A set that covers at least half of the blocks in
// ipv6RegistryBlocks admits the IPv6 internet as well.
func (s AddressSet) AdmitsInternetIPv6() bool {
	return ipv6InternetSpace.admittedBy(s.v6) ||
		2*spanTotal(s.Intersect(ipv6RegistryBlocks).v6) >= spanTotal(ipv6RegistryBlocks.v6)
}

// ContainsAllAddresses reports whether the set holds every address of either
// family: all of IPv4, or all of IPv6 down to /64 precision. It is stricter
// than AdmitsInternet, which also counts a set that only covers most of the
// routable space. Use it for a field that promises "every address".
func (s AddressSet) ContainsAllAddresses() bool {
	full := func(spans []span, hi uint64) bool {
		return len(spans) == 1 && spans[0].lo == 0 && spans[0].hi == hi
	}
	return full(s.v4, 1<<32-1) || full(s.v6, ^uint64(0))
}

// CoversInternet reports whether the entries, taken together, admit the
// internet in either address family. Entries that cannot be read are ignored;
// use ParseAddressSet to see them, to apply ParseOptions, or to subtract a
// deny list first.
func CoversInternet(entries ...string) bool {
	set, _ := ParseAddressSet(entries, ParseOptions{})
	return set.AdmitsInternet()
}

// span is an inclusive range of addresses. IPv4 spans hold the 32-bit address;
// IPv6 spans hold the top 64 bits, so one unit is a /64.
type span struct{ lo, hi uint64 }

// parseEntry reads one unlabeled entry. A nil span with ok reports an entry
// that parsed but is narrower than the set can hold.
func parseEntry(s string, opts ParseOptions) (sp *span, is4 bool, ok bool) {
	if opts.UnspecifiedIsAny && !strings.ContainsAny(s, "/-") {
		// Every spelling of the unspecified address counts: "::0",
		// "0:0:0:0:0:0:0:0" and "0000::" are all "::", and parseAddr unmaps
		// "::ffff:0.0.0.0" to the IPv4 "0.0.0.0".
		if a, err := parseAddr(s); err == nil && a.IsUnspecified() {
			if a.Is4() {
				return &span{0, 1<<32 - 1}, true, true
			}
			return &span{0, ^uint64(0)}, false, true
		}
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, false, false
		}
		sp, is4 := prefixSpan(p)
		return sp, is4, true
	}
	if first, last, found := strings.Cut(s, "-"); found {
		lo, err := parseAddr(first)
		if err != nil {
			return nil, false, false
		}
		hi, err := parseAddr(last)
		if err != nil || lo.Is4() != hi.Is4() || hi.Less(lo) {
			return nil, false, false
		}
		if lo.Is4() {
			return &span{addr4(lo), addr4(hi)}, true, true
		}
		return &span{addr6Top(lo), addr6Top(hi)}, false, true
	}
	a, err := parseAddr(s)
	if err != nil {
		return nil, false, false
	}
	sp, is4 = prefixSpan(netip.PrefixFrom(a, a.BitLen()))
	return sp, is4, true
}

// parseAddr parses one address, dropping any zone and unmapping IPv4-mapped
// IPv6 so the two spellings of an IPv4 address compare equal.
func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, err
	}
	return a.WithZone("").Unmap(), nil
}

// prefixSpan converts a prefix to the span it covers. It masks host bits and
// reads IPv4-mapped IPv6 as IPv4. An IPv6 prefix longer than /64 returns a nil
// span.
func prefixSpan(p netip.Prefix) (*span, bool) {
	p = netip.PrefixFrom(p.Addr().WithZone(""), p.Bits()).Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Addr().Is4() {
		lo := addr4(p.Addr())
		return &span{lo, lo + (uint64(1) << (32 - p.Bits())) - 1}, true
	}
	switch {
	case p.Bits() > 64:
		return nil, false
	case p.Bits() == 0:
		return &span{0, ^uint64(0)}, false
	}
	lo := addr6Top(p.Addr())
	return &span{lo, lo + (uint64(1) << (64 - p.Bits())) - 1}, false
}

func addr4(a netip.Addr) uint64 {
	b := a.As4()
	return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
}

func addr6Top(a netip.Addr) uint64 {
	b := a.As16()
	var v uint64
	for _, x := range b[:8] {
		v = v<<8 | uint64(x)
	}
	return v
}

// mergeSpans returns the union of spans as sorted, disjoint, non-adjacent
// spans.
func mergeSpans(spans []span) []span {
	sorted := slices.Clone(spans)
	slices.SortFunc(sorted, func(a, b span) int { return cmp.Compare(a.lo, b.lo) })
	var out []span
	for _, sp := range sorted {
		if n := len(out); n > 0 && (sp.lo <= out[n-1].hi || sp.lo-out[n-1].hi == 1) {
			out[n-1].hi = max(out[n-1].hi, sp.hi)
			continue
		}
		out = append(out, sp)
	}
	return out
}

// subtractSpans returns the addresses in from that are not in remove. Both
// must be merged.
func subtractSpans(from, remove []span) []span {
	var out []span
	for _, sp := range from {
		lo := sp.lo
		done := false
		for _, r := range remove {
			if r.hi < lo || r.lo > sp.hi {
				continue
			}
			if r.lo > lo {
				out = append(out, span{lo, r.lo - 1})
			}
			if r.hi >= sp.hi {
				done = true
				break
			}
			lo = r.hi + 1
		}
		if !done {
			out = append(out, span{lo, sp.hi})
		}
	}
	return out
}

// internetSpace is the part of an address family internet hosts send from, in
// span units, with the block size whose presence alone counts as open.
type internetSpace struct {
	lo, hi uint64
	block  uint64
}

var (
	// IPv4 outside 224.0.0.0/3; the block is a /7.
	ipv4InternetSpace = internetSpace{lo: 0, hi: 224<<24 - 1, block: 1 << 25}
	// IPv6 2000::/3 in /64 units; the block is a /11.
	ipv6InternetSpace = internetSpace{lo: 0x2000 << 48, hi: 0x3fff_ffff_ffff_ffff, block: 1 << 53}
)

// ipv6RegistryBlocks are the large blocks IANA has allocated to the regional
// registries, from the IPv6 Global Unicast Address Assignments registry.
// Blocks allocated since 2019, such as 2a10::/12, are left out: counting them
// would raise the threshold.
var ipv6RegistryBlocks, _ = ParseAddressSet([]string{
	"2001::/16", "2003::/18", "2400::/12", "2600::/12", "2800::/12", "2a00::/12", "2c00::/12",
}, ParseOptions{})

// spanTotal is the number of units disjoint spans hold. The spans must not
// hold all 2^64 units.
func spanTotal(spans []span) uint64 {
	var total uint64
	for _, sp := range spans {
		total += sp.hi - sp.lo + 1
	}
	return total
}

// admittedBy reports whether merged spans open this space: they contain an
// aligned block, or cover at least half the space.
func (s internetSpace) admittedBy(spans []span) bool {
	var total uint64
	for _, sp := range spans {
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

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package netx

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Every case below is synthetic: each covers a spelling or an edge of the
// coverage rule, not a value measured on a cloud account.

func TestCoversInternet(t *testing.T) {
	// evenSlash8s returns n non-adjacent /8s (0.0.0.0/8, 2.0.0.0/8, ...). No
	// two of them form an aligned /7, so only the half-the-space test can
	// open them. 112 /8s is exactly half of the space below 224.0.0.0.
	evenSlash8s := func(n int) []string {
		out := make([]string, n)
		for i := range n {
			out[i] = fmt.Sprintf("%d.0.0.0/8", 2*i)
		}
		return out
	}

	tests := []struct {
		name    string
		entries []string
		want    bool
	}{
		{"empty list admits nothing", nil, false},
		{"IPv4 any", []string{"0.0.0.0/0"}, true},
		{"IPv6 any", []string{"::/0"}, true},
		{"surrounding whitespace", []string{"  0.0.0.0/0 "}, true},
		{"non-canonical /0 is masked", []string{"1.2.3.4/0"}, true},
		{"IPv4 halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"one IPv4 half", []string{"128.0.0.0/1"}, true},
		{"private /8", []string{"10.0.0.0/8"}, false},
		{"all RFC 1918 ranges", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, false},
		{"aligned /7", []string{"2.0.0.0/7"}, true},
		{"adjacent /8s that straddle a /7 boundary", []string{"1.0.0.0/8", "2.0.0.0/8"}, false},
		{"adjacent /8s that form an aligned /7", []string{"2.0.0.0/8", "3.0.0.0/8"}, true},
		{"overlapping ranges merge into a /7", []string{"4.0.0.0/8", "4.128.0.0/9", "5.0.0.0/8"}, true},
		{"scattered /8s covering exactly half", evenSlash8s(112), true},
		{"scattered /8s one short of half", evenSlash8s(111), false},
		{"multicast and reserved space do not count", []string{"224.0.0.0/3"}, false},
		{"IPv6 global unicast", []string{"2000::/3"}, true},
		{"IPv6 halves", []string{"::/1", "8000::/1"}, true},
		{"IPv6 aligned /11", []string{"2000::/11"}, true},
		{"IPv6 /12", []string{"2000::/12"}, false},
		// Synthetic: rules made of the blocks the registries hold.
		{"IPv6 registry blocks", []string{"2001::/16", "2400::/12", "2600::/12", "2800::/12", "2a00::/12", "2c00::/12"}, true},
		{"IPv6 half of the registry blocks", []string{"2400::/12", "2600::/12", "2a00::/12"}, true},
		{"IPv6 two registry blocks", []string{"2600::/12", "2a00::/12", "2001::/16"}, false},
		{"IPv6 unallocated /12s", []string{"3000::/12", "3020::/12", "3040::/12"}, false},
		{"IPv6 unique local", []string{"fc00::/7"}, false},
		{"IPv6 host routes are too narrow to count", []string{"2001:db8::1/128"}, false},
		{"IPv4-mapped IPv6 any", []string{"::ffff:0.0.0.0/96"}, true},
		{"IPv4-mapped IPv6 host", []string{"::ffff:10.0.0.1"}, false},
		{"cidr label", []string{"cidr:0.0.0.0/0"}, true},
		{"ip label", []string{"ip:203.0.113.7"}, false},
		{"label is case-insensitive", []string{"CIDR:0.0.0.0/1", "Cidr:128.0.0.0/1"}, true},
		{"full IPv4 range", []string{"0.0.0.0-255.255.255.255"}, true},
		{"IPv4 range split in two", []string{"0.0.0.0-127.255.255.255", "128.0.0.0 - 223.255.255.255"}, true},
		{"narrow IPv4 range", []string{"198.51.100.0-198.51.100.255"}, false},
		{"bare unspecified IPv4 is one host by default", []string{"0.0.0.0"}, false},
		{"bare unspecified IPv6 is one host by default", []string{"::"}, false},
		{"unparseable entry is ignored", []string{"not-an-address"}, false},
		{"unparseable entry beside an open one", []string{"bogus", "0.0.0.0/0"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, CoversInternet(tt.entries...))
		})
	}
}

func TestParseAddressSet_UnspecifiedIsAny(t *testing.T) {
	opts := ParseOptions{UnspecifiedIsAny: true}

	v4, unparsed := ParseAddressSet([]string{"0.0.0.0"}, opts)
	assert.Empty(t, unparsed)
	assert.True(t, v4.AdmitsInternetIPv4())
	assert.False(t, v4.AdmitsInternetIPv6())

	v6, unparsed := ParseAddressSet([]string{"ip:::"}, opts)
	assert.Empty(t, unparsed)
	assert.True(t, v6.AdmitsInternetIPv6())
	assert.False(t, v6.AdmitsInternetIPv4())

	// The option changes bare addresses only; a host prefix stays a host.
	host, _ := ParseAddressSet([]string{"0.0.0.0/32"}, opts)
	assert.False(t, host.AdmitsInternet())

	// Other spellings of the unspecified address, with the option on and off.
	spellings := []struct {
		entry string
		ipv4  bool
	}{
		{"::0", false},
		{"0:0:0:0:0:0:0:0", false},
		{"0000::", false},
		{"::ffff:0.0.0.0", true},
	}
	for _, sp := range spellings {
		t.Run(sp.entry, func(t *testing.T) {
			on, unparsed := ParseAddressSet([]string{sp.entry}, opts)
			assert.Empty(t, unparsed)
			assert.True(t, on.ContainsAllAddresses(), "option on: every address of its family")
			assert.Equal(t, sp.ipv4, on.AdmitsInternetIPv4())
			assert.Equal(t, !sp.ipv4, on.AdmitsInternetIPv6())

			off, unparsed := ParseAddressSet([]string{sp.entry}, ParseOptions{})
			assert.Empty(t, unparsed)
			assert.False(t, off.ContainsAllAddresses(), "option off: one host")
			assert.False(t, off.AdmitsInternet())
		})
	}
}

func TestParseAddressSet_Unparsed(t *testing.T) {
	entries := []string{
		"0.0.0.0/33",                 // prefix too long
		"300.0.0.0/8",                // octet out of range
		"10.0.0.9-10.0.0.1",          // reversed range
		"10.0.0.0-2001:db8::1",       // mixed-family range
		"example.com",                // a hostname, not an address
		"",                           // empty entries are skipped, not reported
		"   ",                        // so are blank ones
		"198.51.100.0/24",            // parses
		"2001:db8::/32",              // parses
		"fe80::1%eth0",               // a zone is dropped, the address parses
		"cidr:not-an-address-either", // the label is stripped before parsing
	}
	set, unparsed := ParseAddressSet(entries, ParseOptions{})
	assert.Equal(t, []string{
		"0.0.0.0/33",
		"300.0.0.0/8",
		"10.0.0.9-10.0.0.1",
		"10.0.0.0-2001:db8::1",
		"example.com",
		"cidr:not-an-address-either",
	}, unparsed)
	assert.False(t, set.AdmitsInternet())
}

func TestAddressSet_ContainsAllAddresses(t *testing.T) {
	tests := []struct {
		name    string
		entries []string
		want    bool
	}{
		{"IPv4 any", []string{"0.0.0.0/0"}, true},
		{"IPv6 any", []string{"::/0"}, true},
		{"IPv4 halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"IPv6 halves", []string{"::/1", "8000::/1"}, true},
		{"full IPv4 range", []string{"0.0.0.0-255.255.255.255"}, true},
		{"one IPv4 half admits the internet but is not every address", []string{"0.0.0.0/1"}, false},
		{"everything below multicast is not every address", []string{"0.0.0.0-223.255.255.255"}, false},
		{"IPv6 global unicast is not every address", []string{"2000::/3"}, false},
		{"a gap of one address", []string{"0.0.0.0-10.0.0.0", "10.0.0.2-255.255.255.255"}, false},
		{"empty", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set, unparsed := ParseAddressSet(tt.entries, ParseOptions{})
			assert.Empty(t, unparsed)
			assert.Equal(t, tt.want, set.ContainsAllAddresses())
		})
	}

	all, _ := ParseAddressSet([]string{"0.0.0.0/0"}, ParseOptions{})
	hole, _ := ParseAddressSet([]string{"203.0.113.7"}, ParseOptions{})
	assert.False(t, all.Subtract(hole).ContainsAllAddresses(), "a deny of one host leaves less than every address")
}

func TestAddressSet_Subtract(t *testing.T) {
	parse := func(entries ...string) AddressSet {
		s, unparsed := ParseAddressSet(entries, ParseOptions{})
		assert.Empty(t, unparsed)
		return s
	}

	tests := []struct {
		name  string
		allow []string
		deny  []string
		want  bool
	}{
		{"no deny list", []string{"0.0.0.0/0"}, nil, true},
		{"deny everything", []string{"0.0.0.0/0"}, []string{"0.0.0.0/0"}, false},
		{"deny everything in halves", []string{"0.0.0.0/0"}, []string{"0.0.0.0/1", "128.0.0.0/1"}, false},
		{"deny one half keeps the other", []string{"0.0.0.0/0"}, []string{"0.0.0.0/1"}, true},
		{
			"deny all but a private range",
			[]string{"0.0.0.0/0"},
			[]string{"0.0.0.0-9.255.255.255", "11.0.0.0-255.255.255.255"},
			false,
		},
		{
			"deny punches a hole in every /7",
			[]string{"0.0.0.0/0"},
			evenHostDenies(),
			// Each /7 loses one address, but the remainder still covers far
			// more than half of the space.
			true,
		},
		{"deny of the other family changes nothing", []string{"0.0.0.0/0"}, []string{"::/0"}, true},
		{"IPv6 deny everything", []string{"::/0"}, []string{"::/0"}, false},
		{"IPv6 deny the global unicast space", []string{"::/0"}, []string{"2000::/3"}, false},
		{"deny on an empty allow list", nil, []string{"10.0.0.0/8"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parse(tt.allow...).Subtract(parse(tt.deny...))
			assert.Equal(t, tt.want, got.AdmitsInternet())
		})
	}
}

func TestAddressSet_UnionIntersect(t *testing.T) {
	parse := func(entries ...string) AddressSet {
		s, unparsed := ParseAddressSet(entries, ParseOptions{})
		assert.Empty(t, unparsed)
		return s
	}

	// Synthetic: two halves joined, and joined across families.
	lower, upper := parse("0.0.0.0/1"), parse("128.0.0.0/1")
	assert.False(t, lower.ContainsAllAddresses())
	assert.True(t, lower.Union(upper).ContainsAllAddresses(), "the two halves together are all of IPv4")
	assert.True(t, parse("::/1").Union(parse("8000::/1")).ContainsAllAddresses(), "the two IPv6 halves together are all of IPv6")
	mixed := parse("10.0.0.0/8").Union(parse("::/0"))
	assert.False(t, mixed.AdmitsInternetIPv4(), "a private IPv4 range stays closed")
	assert.True(t, mixed.AdmitsInternetIPv6(), "a union keeps each family")

	// Synthetic: an intersection keeps only the overlap.
	both := parse("0.0.0.0/0").Intersect(parse("10.0.0.0/8"))
	assert.False(t, both.AdmitsInternet())
	assert.False(t, both.IsEmpty())
	assert.True(t, parse("10.0.0.0/8").Intersect(parse("11.0.0.0/8")).IsEmpty(), "disjoint sets share nothing")
	assert.True(t, parse("::/0").Intersect(parse("0.0.0.0/0")).IsEmpty(), "the families never overlap")
	assert.True(t, AddressSet{}.IsEmpty())
}

// evenHostDenies returns one host address at the start of every /7 below
// 224.0.0.0.
func evenHostDenies() []string {
	var out []string
	for i := 0; i < 224; i += 2 {
		out = append(out, fmt.Sprintf("%d.0.0.1/32", i))
	}
	return out
}

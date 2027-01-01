// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseIPv4WithDottedMask(t *testing.T) {
	tests := []struct {
		ip       string
		mask     string
		expected RawIP
	}{
		{
			ip:   "192.168.1.1",
			mask: "",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    24, // default mask
				HasPrefixLength: false,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "1.2.3",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    24, // default mask
				HasPrefixLength: false,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "255.0.255.0",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    24, // default mask
				HasPrefixLength: false,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "350.450.555.678",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    24, // default mask
				HasPrefixLength: false,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "0.0.0.0",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    0,
				HasPrefixLength: true,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "255.0.0.0",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    8,
				HasPrefixLength: true,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "255.255.0.0",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    16,
				HasPrefixLength: true,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "255.255.255.0",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    24,
				HasPrefixLength: true,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "255.255.255.255",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    32,
				HasPrefixLength: true,
			},
		},
		{
			ip:   "192.168.1.1",
			mask: "255.255.240.0",
			expected: RawIP{
				IP:              net.ParseIP("192.168.1.1"),
				Version:         4,
				PrefixLength:    20,
				HasPrefixLength: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%s", tt.ip, tt.mask), func(t *testing.T) {
			result := ParseIPv4WithDottedMask(tt.ip, tt.mask)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestCreateMask(t *testing.T) {
	tests := []struct {
		mask     int
		offset   int
		maxBytes int
		res      []byte
	}{
		{0, 0, 1, []byte{0x00}},
		{1, 0, 1, []byte{0x80}},
		{5, 0, 1, []byte{0xf8}},
		{8, 0, 1, []byte{0xff}},
		{9, 0, 1, []byte{0xff}},
		{9, 0, 2, []byte{0xff, 0x80}},
		{4, 4, 1, []byte{0x0f}},
		{7, 1, 1, []byte{0x7f}},
		{5, 3, 1, []byte{0x1f}},
		{6, 3, 2, []byte{0x1f, 0x80}},
		{6, 3, 1, []byte{0x1f}},
		{16, 48, 16, []byte{0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0}},
	}

	for i := range tests {
		cur := tests[i]
		t.Run(fmt.Sprintf("bits=%d off=%d max=%d", cur.mask, cur.offset, cur.maxBytes), func(t *testing.T) {
			res := createMask(cur.mask, cur.offset, cur.maxBytes)
			assert.Equal(t, cur.res, res)
		})
	}
}

func TestIntIP(t *testing.T) {
	assert.Equal(t, net.ParseIP("172.0.0.1"), int2ip(2885681153))
	assert.Equal(t, net.ParseIP("0.0.0.0"), int2ip(0))
	assert.Equal(t, net.ParseIP(""), net.IP(nil))
	assert.Equal(t, net.ParseIP("255.255.255.255"), int2ip(1<<33-1))
}

func TestParseIPPrefixLength(t *testing.T) {
	for _, s := range []string{"::1/-5", "10.0.0.1/-1", "10.0.0.1/-99999999999999999999", "10.0.0.1/x"} {
		assert.Nil(t, ParseIP(s).IP, s)
	}
	for s, want := range map[string]int{"::1/0": 0, "::1/128": 128, "::1/129": 128, "10.0.0.1/33": 32, "10.0.0.1/99999999999999999999": 32, "10.0.0.1/0": 0, "10.0.0.1/32": 32, "10.0.0.1/": 8, "::1": 64} {
		got := ParseIP(s)
		assert.NotNil(t, got.IP, s)
		assert.Equal(t, want, got.PrefixLength, s)
	}
}

func TestIPInRangeOfWiderNetwork(t *testing.T) {
	assert.False(t, ParseIP("10.0.0.0/8").inRange(ParseIP("10.0.0.0/16")))
	assert.True(t, ParseIP("10.0.0.0/16").inRange(ParseIP("10.0.0.0/16")))
}

func TestIPInRangeOfNetwork(t *testing.T) {
	tests := []struct {
		ip, network string
		want        bool
	}{
		// an address without a prefix length is compared by the network's
		{"10.0.0.7", "10.0.0.0/24", true},
		{"10.200.1.5", "10.0.0.0/24", false},
		{"192.168.1.5", "192.168.0.0/16", true},
		{"172.20.5.5", "172.16.0.0/12", true},
		{"172.32.0.1", "172.16.0.0/12", false},
		{"8.8.8.8", "0.0.0.0/0", true},
		{"1.2.3.4", "1.2.3.4/32", true},
		{"1.2.3.5", "1.2.3.4/32", false},
		{"224.0.0.5", "224.0.0.0/4", true},
		{"2001:db8:1::1", "2001:db8::/32", true},
		{"2001:db9::1", "2001:db8::/32", false},
		{"2001:db8::2", "2001:db8::1/128", false},
		{"::1", "::/0", true},
		// a network is in the range if all of it is
		{"10.0.5.1/24", "10.0.0.0/8", true},
		{"10.0.0.0/8", "10.0.0.0/24", false},
		{"0.0.0.0/0", "10.0.0.0/8", false},
		// a range without a prefix length is the network of its address class
		{"10.0.0.5", "10.0.0.0", true},
		{"192.2.4.4", "192.2.3.0", false},
		// multicast addresses have no class network
		{"8.8.8.8", "224.0.0.1", false},
		{"224.0.0.1", "224.0.0.1", true},
		// different address families, and values that are not addresses
		{"8.8.8.8", "::/0", false},
		{"::1", "0.0.0.0/0", false},
		{"nope", "0.0.0.0/0", false},
		{"nope", "nope", false},
	}
	for _, tt := range tests {
		t.Run(tt.ip+" in "+tt.network, func(t *testing.T) {
			assert.Equal(t, tt.want, ParseIP(tt.ip).inRange(ParseIP(tt.network)))
		})
	}
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAddressesAdmitInternet(t *testing.T) {
	// Synthetic: address group members and listener allow-lists built for the
	// coverage rule; no target showed these.
	tests := []struct {
		name    string
		entries []any
		want    bool
	}{
		{"all addresses", []any{"0.0.0.0/0"}, true},
		{"all addresses v6", []any{"::/0"}, true},
		{"half the internet", []any{"0.0.0.0/1"}, true},
		{"an aligned /7", []any{"2.0.0.0/7"}, true},
		{"an aligned IPv6 /11", []any{"2600::/11"}, true},
		{"padded range covering everything", []any{" 0.0.0.0 - 255.255.255.255 "}, true},
		// Synthetic: these used to read closed, because each entry was judged on
		// its own and none is a /8 or wider.
		{"/9s adding up to an aligned /7", lowerAndUpperNines(2, 3), true},
		{"/9s adding up to an unaligned /7", lowerAndUpperNines(1, 2), false},
		{"ranges adding up to a /7", []any{"2.0.0.0-2.255.255.255", "3.0.0.0-3.255.255.255"}, true},
		// Synthetic: a lone public /8 (or IPv6 /32), or a range that wide,
		// counted under the old /8 rule; netx does not count it.
		{"lone public /8", []any{"13.0.0.0/8"}, false},
		{"range spanning a full /8", []any{"13.0.0.0-13.255.255.255"}, false},
		{"range of two /8s holding no aligned /7", []any{"11.0.0.0-12.255.255.255"}, false},
		{"broad v6 range", []any{"2600:1f00::-2600:1fff:ffff:ffff:ffff:ffff:ffff:ffff"}, false},
		{"range crossing out of private space, holding 12.0.0.0/7", []any{"10.0.0.0-13.255.255.255"}, true},

		{"private blocks", []any{"10.0.0.0/8", "192.168.0.0/16"}, false},
		{"single host", []any{"203.0.113.5/32"}, false},
		{"bare address", []any{"203.0.113.5"}, false},
		{"narrow public range", []any{"203.0.113.10-203.0.113.20"}, false},
		{"reversed range", []any{"255.255.255.255-0.0.0.0"}, false},
		{"mixed family range", []any{"0.0.0.0-ffff::"}, false},
		{"garbage", []any{"not-an-ip-at-all", "13.0.0.0-"}, false},
		{"non-string entries", []any{42, "10.0.0.0/8"}, false},
		{"empty", []any{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, addressesAdmitInternet(tt.entries))
		})
	}
}

func TestOpenRulesByPort(t *testing.T) {
	// Synthetic: rule sets built for the per-port union; no target showed these.
	tcp := func(from, to int64, sources ...string) portRule {
		return portRule{protocol: "tcp", from: from, to: to, sources: sources}
	}
	tests := []struct {
		name  string
		rules []portRule
		want  []int
	}{
		// The halves of 2.0.0.0/7: neither admits the internet on its own.
		{"split halves on the same port", []portRule{tcp(22, 22, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"split halves on different ports", []portRule{tcp(22, 22, "2.0.0.0/8"), tcp(443, 443, "3.0.0.0/8")}, []int{}},
		// A /1 admits the internet on its own, so each is open on its port.
		{"/1 halves on different ports", []portRule{tcp(22, 22, "0.0.0.0/1"), tcp(443, 443, "128.0.0.0/1")}, []int{0, 1}},
		{"range plus single port with complementary /8s", []portRule{tcp(20, 25, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"ranges that do not overlap", []portRule{tcp(20, 21, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{}},
		{
			"all-ports rule plus single-port rule with complementary /8s",
			[]portRule{{protocol: "tcp", allPorts: true, sources: []string{"2.0.0.0/8"}}, tcp(22, 22, "3.0.0.0/8")},
			[]int{0, 1},
		},
		{
			"any-protocol rule plus a tcp rule with complementary /8s",
			[]portRule{{anyProtocol: true, allPorts: true, sources: []string{"2.0.0.0/8"}}, tcp(22, 22, "3.0.0.0/8")},
			[]int{0, 1},
		},
		{"different protocols do not combine", []portRule{tcp(22, 22, "2.0.0.0/8"), {protocol: "udp", from: 22, to: 22, sources: []string{"3.0.0.0/8"}}}, []int{}},
		{"lone public /8", []portRule{tcp(22, 22, "13.0.0.0/8")}, []int{}},
		{"private rule beside an open one on the same port", []portRule{tcp(22, 22, "0.0.0.0/0"), tcp(22, 22, "10.0.0.0/8"), tcp(80, 80, "10.0.0.0/8")}, []int{0, 1}},
		{"rule without sources", []portRule{tcp(22, 22)}, []int{}},
		{"empty", nil, []int{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, openRulesByPort(tt.rules))
		})
	}
}

// lowerAndUpperNines returns both /9 halves of each /8 from first to last, so
// that together they form whole /8s without any single entry being one.
func lowerAndUpperNines(first, last int) []any {
	res := []any{}
	for i := first; i <= last; i++ {
		res = append(res, fmt.Sprintf("%d.0.0.0/9", i), fmt.Sprintf("%d.128.0.0/9", i))
	}
	return res
}

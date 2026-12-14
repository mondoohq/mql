// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCidrEntryIsPublic(t *testing.T) {
	// Synthetic: CIDR arithmetic on fixed ranges; no target showed these.
	assert.True(t, cidrEntryIsPublic("0.0.0.0/0", ""))
	assert.True(t, cidrEntryIsPublic("", "::/0"))
	assert.True(t, cidrEntryIsPublic("0.0.0.0/1", ""))
	assert.True(t, cidrEntryIsPublic("52.0.0.0/7", ""))
	assert.True(t, cidrEntryIsPublic("", "2600::/11"))
	// Synthetic: a lone public /8 or IPv6 /32 counted as public under the old
	// /8 rule; netx does not count it.
	assert.False(t, cidrEntryIsPublic("13.0.0.0/8", ""))
	assert.False(t, cidrEntryIsPublic("", "2600:1f00::/24"))
	assert.False(t, cidrEntryIsPublic("10.0.0.0/8", ""))
	assert.False(t, cidrEntryIsPublic("", "2001:db8::/32"))
	assert.False(t, cidrEntryIsPublic("", ""))
	assert.False(t, cidrEntryIsPublic("not-a-cidr", ""))
}

func TestInternetSources(t *testing.T) {
	// Synthetic: security group rule ranges built for the selection logic; no
	// target showed these.
	tests := []struct {
		name    string
		sources []string
		want    []string
	}{
		{"all IPv4", []string{"0.0.0.0/0"}, []string{"0.0.0.0/0"}},
		{"private range beside the internet is not paired", []string{"10.0.0.0/8", "0.0.0.0/0"}, []string{"0.0.0.0/0"}},
		{"split halves, each wide on its own", []string{"0.0.0.0/1", "128.0.0.0/1"}, []string{"0.0.0.0/1", "128.0.0.0/1"}},
		{
			"narrow ranges that only add up are all paired",
			[]string{"0.0.0.0/9", "0.128.0.0/9", "1.0.0.0/9", "1.128.0.0/9"},
			[]string{"0.0.0.0/9", "0.128.0.0/9", "1.0.0.0/9", "1.128.0.0/9"},
		},
		{"IPv4 and IPv6", []string{"::/0", "0.0.0.0/0", "10.0.0.0/8"}, []string{"0.0.0.0/0", "::/0"}},
		{"IPv6 family alone admits", []string{"::/0", "203.0.113.0/24"}, []string{"::/0"}},
		{"duplicates are paired once", []string{"0.0.0.0/0", "0.0.0.0/0"}, []string{"0.0.0.0/0"}},
		{"lone public /8", []string{"3.0.0.0/8"}, []string{}},
		{"private and narrow", []string{"10.0.0.0/8", "203.0.113.7/32"}, []string{}},
		{"unparseable", []string{"not-a-cidr"}, []string{}},
		{"empty", nil, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, internetSources(tt.sources))
		})
	}
}

func TestOpenRulesByPort(t *testing.T) {
	// Synthetic: rule sets built for the per-port union; no target showed these.
	tcp := func(from, to int64, sources ...string) portRule {
		return newPortRule("tcp", from, to, sources)
	}
	tests := []struct {
		name  string
		rules []portRule
		want  []int
	}{
		// The halves of 2.0.0.0/7: neither admits the internet on its own.
		{"split halves on the same port", []portRule{tcp(22, 22, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"split halves on different ports", []portRule{tcp(22, 22, "2.0.0.0/8"), tcp(443, 443, "3.0.0.0/8")}, []int{}},
		{"/1 halves on the same port", []portRule{tcp(22, 22, "0.0.0.0/1"), tcp(22, 22, "128.0.0.0/1")}, []int{0, 1}},
		{"range plus single port with complementary halves", []portRule{tcp(20, 25, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"ranges that do not overlap", []portRule{tcp(20, 21, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{}},
		{"all-ports rule plus single-port rule with complementary halves", []portRule{tcp(-1, -1, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"0-65535 counts as all ports", []portRule{tcp(0, 65535, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"all-protocols rule plus a tcp rule", []portRule{newPortRule("-1", -1, -1, []string{"2.0.0.0/8"}), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"tcp and udp do not combine", []portRule{tcp(22, 22, "2.0.0.0/8"), newPortRule("udp", 22, 22, []string{"3.0.0.0/8"})}, []int{}},
		{"lone public /8", []portRule{tcp(22, 22, "13.0.0.0/8")}, []int{}},
		{"empty", nil, []int{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, openRulesByPort(tt.rules))
		})
	}
}

func TestPairedSources(t *testing.T) {
	// Synthetic: rule sets built for the network ACL pairing.
	tcp := func(sources ...string) portRule { return newPortRule("tcp", 22, 22, sources) }

	// The halves of a /7 in two rules: each rule pairs its own half.
	assert.Equal(t, [][]string{{"2.0.0.0/8"}, {"3.0.0.0/8"}},
		pairedSources([]portRule{tcp("2.0.0.0/8"), tcp("3.0.0.0/8")}))
	// A private range in a second rule on the open port is not paired.
	assert.Equal(t, [][]string{{"0.0.0.0/0"}, nil},
		pairedSources([]portRule{tcp("0.0.0.0/0"), tcp("10.0.0.0/8")}))
	// A rule on a port nothing opens pairs nothing.
	assert.Equal(t, [][]string{nil, nil},
		pairedSources([]portRule{tcp("2.0.0.0/8"), newPortRule("tcp", 443, 443, []string{"3.0.0.0/8"})}))
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// These tests cover the cases the exposure predicates used to get wrong. Every
// one of them is a failed-open verdict: the resource is reachable and the
// provider reported that it was not, so a policy asserting "not reachable from
// the internet" passed over an exposed resource.

func TestIsInternetOpenSourcePrefixParsesRatherThanCompares(t *testing.T) {
	open := []string{
		"*", "any", "Any", "internet", "Internet", " INTERNET ",
		"0.0.0.0/0", " 0.0.0.0/0 ",
		"::/0",
		// the same zero-length IPv6 prefix written out in full -- a string
		// compare recognized only the short spelling
		"0000:0000:0000:0000:0000:0000:0000:0000/0",
		// Synthetic: these used to read closed because only a zero-length
		// prefix counted; netx counts a range as wide as the internet.
		"0.0.0.0/1", "128.0.0.0/1", "2.0.0.0/7", "2600::/11",
	}
	for _, p := range open {
		assert.True(t, isInternetOpenSourcePrefix(p), "%q should be internet-open", p)
	}

	closed := []string{
		"", "10.0.0.0/8", "13.0.0.0/8", "2001:db8::/32",
		"VirtualNetwork", "AzureLoadBalancer", "not-a-prefix", "0.0.0.0",
	}
	for _, p := range closed {
		assert.False(t, isInternetOpenSourcePrefix(p), "%q should not be internet-open on its own", p)
	}
}

// TestPrefixesCoverInternet is the case a per-entry check cannot see: a source
// list can admit the internet without any single entry doing so.
func TestPrefixesCoverInternet(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prefixes []string
		want     bool
	}{
		{"the two IPv4 halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"halves in either order", []string{"128.0.0.0/1", "0.0.0.0/1"}, true},
		{"quarters", []string{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"}, true},
		{"halves with unrelated entries mixed in", []string{"10.0.0.0/8", "0.0.0.0/1", "203.0.113.0/24", "128.0.0.0/1"}, true},
		{"a single zero-length prefix still counts", []string{"0.0.0.0/0"}, true},
		{"a named tag still counts", []string{"10.0.0.0/8", "Internet"}, true},
		{"a zero-length IPv6 prefix counts on its own", []string{"::/0"}, true},
		// Synthetic: these used to read closed, because only full IPv4 coverage
		// counted; netx counts half the routable space, or an aligned /7.
		{"one half alone", []string{"0.0.0.0/1"}, true},
		{"two /8s forming an aligned /7", []string{"2.0.0.0/8", "3.0.0.0/8"}, true},
		{"IPv6 halves are summed too", []string{"::/1", "8000::/1"}, true},

		{"two /8s not forming an aligned /7", []string{"3.0.0.0/8", "4.0.0.0/8"}, false},
		{"a lone public /8", []string{"13.0.0.0/8"}, false},
		{"ordinary allowlist", []string{"10.0.0.0/8", "203.0.113.0/24"}, false},
		{"IPv4 and IPv6 blocks do not combine", []string{"13.0.0.0/8", "2600::/12"}, false},
		{"empty list", nil, false},
		{"unparseable entries are ignored, not assumed open", []string{"garbage", "also-garbage"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, prefixesCoverInternet(tc.prefixes))
		})
	}
}

// TestStrictCoverage pins the deny-side reading: a deny source counts as every
// address of a family only when it certainly is, and each family on its own.
func TestStrictCoverage(t *testing.T) {
	// Synthetic: deny rule sources built for the strict reading.
	tests := []struct {
		name       string
		prefixes   []string
		all4, all6 bool
	}{
		{"any-source tag", []string{"*"}, true, true},
		{"Internet tag", []string{"Internet"}, true, true},
		{"IPv4 any", []string{"0.0.0.0/0"}, true, false},
		{"IPv4 halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true, false},
		{"IPv6 any", []string{"::/0"}, false, true},
		{"both families", []string{"0.0.0.0/0", "::/0"}, true, true},
		{"half is not every address", []string{"0.0.0.0/1"}, false, false},
		{"host bits set: not read wider than written", []string{"10.1.2.3/0"}, false, false},
		{"IPv4-mapped is not read as IPv4", []string{"::ffff:0.0.0.0/96"}, false, false},
		{"a bare 0.0.0.0 is one host", []string{"0.0.0.0"}, false, false},
		{"non-internet tag", []string{"VirtualNetwork"}, false, false},
		{"empty", nil, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			all4, all6 := strictCoverage(tt.prefixes)
			assert.Equal(t, tt.all4, all4, "IPv4")
			assert.Equal(t, tt.all6, all6, "IPv6")
		})
	}
}

// TestFirewallRuleAllowsAnyInternetSpans covers the database firewall rule
// forms that a string compare on the start address got wrong in both
// directions.
func TestFirewallRuleAllowsAnyInternetSpans(t *testing.T) {
	for _, tc := range []struct {
		name       string
		start, end string
		want       bool
	}{
		{"the whole address space", "0.0.0.0", "255.255.255.255", true},
		{"starts at 1.0.0.0 -- the whole routable internet", "1.0.0.0", "255.255.255.255", true},
		{"off by one at the bottom", "0.0.0.1", "255.255.255.255", true},
		{"the documented wide-partial case", "0.0.0.0", "128.255.255.255", true},
		{"a range holding an aligned /7", "2.0.0.0", "3.255.255.255", true},

		{"the allow-all-Azure-services rule is not internet-open", "0.0.0.0", "0.0.0.0", false},
		{"two addresses is not the internet", "0.0.0.0", "0.0.0.1", false},
		{"an office allowlist", "203.0.113.0", "203.0.113.255", false},
		{"a private range", "10.0.0.0", "10.255.255.255", false},
		{"a lone public /8", "13.0.0.0", "13.255.255.255", false},
		{"an inverted range admits nothing", "255.255.255.255", "0.0.0.0", false},
		{"unparseable input is not assumed open", "", "255.255.255.255", false},
		{"a missing end is not assumed open", "0.0.0.0", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, firewallRuleAllowsAnyInternet(tc.start, tc.end))
		})
	}
}

// TestAksApiServerAllowlistMustActuallyRestrict pins the AKS case. Treating any
// non-empty authorized-IP list as a restriction meant a cluster allowlisted to
// 0.0.0.0/0 -- which is what several Terraform modules emit when the field
// cannot be left empty -- reported its API server as unreachable.
func TestAksApiServerAllowlistMustActuallyRestrict(t *testing.T) {
	for _, tc := range []struct {
		name    string
		private bool
		pna     string
		ranges  []string
		want    bool
	}{
		{"public cluster, no allowlist", false, "Enabled", nil, true},
		{"allowlisted to the whole internet", false, "Enabled", []string{"0.0.0.0/0"}, true},
		{"allowlisted to the two IPv4 halves", false, "Enabled", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		// Synthetic: used to read restricted because it is not all of IPv4.
		{"allowlisted to an aligned /7", false, "Enabled", []string{"2.0.0.0/7"}, true},

		{"a real allowlist restricts", false, "Enabled", []string{"203.0.113.0/24"}, false},
		{"a real allowlist with several entries restricts", false, "Enabled", []string{"203.0.113.0/24", "198.51.100.0/24"}, false},
		{"a lone public /8 restricts", false, "Enabled", []string{"13.0.0.0/8"}, false},
		{"private clusters are never reachable", true, "Enabled", nil, false},
		{"private wins even over an open allowlist", true, "Enabled", []string{"0.0.0.0/0"}, false},
		{"public network access disabled closes it", false, "Disabled", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, aksApiServerInternetReachable(tc.private, tc.pna, tc.ranges))
		})
	}
}

// TestSecurityRuleSplitHalvesSource checks the set-level reasoning reaches the
// NSG rule predicates, not just the standalone helper.
func TestSecurityRuleSplitHalvesSource(t *testing.T) {
	assert.True(t, securityRuleAllowsInternetIngress("Inbound", "Allow", "",
		[]string{"0.0.0.0/1", "128.0.0.0/1"}),
		"a rule whose source list covers all of IPv4 is internet-open")

	// Synthetic: half the address space used to read closed; netx counts it.
	assert.True(t, securityRuleAllowsInternetIngress("Inbound", "Allow", "",
		[]string{"0.0.0.0/1"}),
		"half the address space admits the internet")

	assert.False(t, securityRuleAllowsInternetIngress("Inbound", "Allow", "",
		[]string{"13.0.0.0/8"}),
		"a lone public /8 does not")

	assert.True(t, ruleSourceIsInternet(map[string]any{
		"sourceAddressPrefixes": []any{"0.0.0.0/1", "128.0.0.0/1"},
	}))

	assert.False(t, ruleSourceIsInternet(map[string]any{
		"sourceAddressPrefixes": []any{"10.0.0.0/8", "203.0.113.0/24"},
	}))
}

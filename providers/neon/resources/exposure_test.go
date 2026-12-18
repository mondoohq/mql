// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
)

// Synthetic: allow-list entries in each format Neon documents; no live project
// was available to measure.
func TestSourcesAdmitInternetSingleEntry(t *testing.T) {
	tests := []struct {
		entry string
		want  bool
	}{
		{"0.0.0.0/0", true},
		{"::/0", true},
		{"2000::/3", true},
		{"0.0.0.0/1", true},
		{"10.0.0.0/8", false},
		{"203.0.113.7/32", false},
		{"203.0.113.7", false},
		{"2001:db8::1", false},
		{"fc00::/7", false},
		{"224.0.0.0/3", false},
		// Ranges written first-last, as the Neon console accepts them.
		{"198.51.100.20-198.51.100.50", false},
		{"0.0.0.0-255.255.255.255", true},
		{"1.0.0.0-127.255.255.255", true},
		{" 0.0.0.0/0 ", true},
		// Malformed entries admit nothing.
		{"not-an-ip", false},
		{"0.0.0.0/33", false},
		{"10.0.0.300", false},
		{"255.255.255.255-0.0.0.0", false},
		{"0.0.0.0-::ffff", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			if got := sourcesAdmitInternet([]string{tt.entry}); got != tt.want {
				t.Errorf("sourcesAdmitInternet(%q) = %v, want %v", tt.entry, got, tt.want)
			}
		})
	}
}

// v4Slash8s returns first.0.0.0/8 through last.0.0.0/8, stepping by step.
func v4Slash8s(first, last, step int) []string {
	out := []string{}
	for i := first; i <= last; i += step {
		out = append(out, fmt.Sprintf("%d.0.0.0/8", i))
	}
	return out
}

// Synthetic: unions of ranges that do or do not cover the internet.
func TestSourcesAdmitInternetUnion(t *testing.T) {
	tests := []struct {
		name    string
		entries []string
		want    bool
	}{
		{"ipv4 split in halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"256 /8s cover all of ipv4", v4Slash8s(0, 255, 1), true},
		{"odd /8s cover half the routable space", v4Slash8s(1, 223, 2), true},
		{"odd /8s one short of half", v4Slash8s(1, 221, 2), false},
		{"two /8s straddling a /7 boundary", []string{"1.0.0.0/8", "2.0.0.0/8"}, false},
		{"two /8s forming an aligned /7", []string{"2.0.0.0/8", "3.0.0.0/8"}, true},
		{"private ranges", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, false},
		{"single hosts", []string{"203.0.113.7", "198.51.100.1/32"}, false},
		{"malformed entry beside an open one", []string{"bogus", "::/0"}, true},
		{"ipv6 /12s forming an aligned /11", []string{"2000::/12", "2010::/12"}, true},
		{"ipv6 /12s with a gap", []string{"2000::/12", "2020::/12"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sourcesAdmitInternet(tt.entries); got != tt.want {
				t.Errorf("sourcesAdmitInternet(%v) = %v, want %v", tt.entries, got, tt.want)
			}
		})
	}
}

// Synthetic: Neon admits every address when the allow list is empty.
func TestAllowListOpen(t *testing.T) {
	if !allowListOpen(nil) {
		t.Error("nil allow list must be open")
	}
	if !allowListOpen([]string{}) {
		t.Error("empty allow list must be open")
	}
	if allowListOpen([]string{"203.0.113.0/24"}) {
		t.Error("a scoped allow list must not be open")
	}
	if !allowListOpen([]string{"203.0.113.0/24", "0.0.0.0/0"}) {
		t.Error("an allow list containing 0.0.0.0/0 must be open")
	}
}

// Synthetic: combinations of project and endpoint settings.
func TestEndpointInternetReachable(t *testing.T) {
	scoped := []string{"203.0.113.0/24"}
	tests := []struct {
		name            string
		public          bool
		disabled        bool
		ips             []string
		protectedOnly   bool
		branchProtected bool
		want            bool
	}{
		{"public, no allow list", true, false, nil, false, false, true},
		{"public connections blocked", false, false, nil, false, false, false},
		{"disabled endpoint", true, true, nil, false, false, false},
		{"scoped allow list", true, false, scoped, false, false, false},
		{"open allow list", true, false, []string{"0.0.0.0/0"}, false, false, true},
		{"protected-only list, unprotected branch", true, false, scoped, true, false, true},
		{"protected-only list, protected branch", true, false, scoped, true, true, false},
		{"protected-only list, blocked project", false, false, scoped, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := endpointInternetReachable(tt.public, tt.disabled, tt.ips, tt.protectedOnly, tt.branchProtected)
			if got != tt.want {
				t.Errorf("endpointInternetReachable = %v, want %v", got, tt.want)
			}
		})
	}
}

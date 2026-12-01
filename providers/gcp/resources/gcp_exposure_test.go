// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestGkeControlPlaneInternetReachable(t *testing.T) {
	tests := []struct {
		name           string
		publicEndpoint bool
		manEnforced    bool
		cidrs          []string
		want           bool
	}{
		{
			name:           "private endpoint is never reachable",
			publicEndpoint: false,
			manEnforced:    false,
			cidrs:          nil,
			want:           false,
		},
		{
			name:           "private endpoint with open authorized cidr still not reachable",
			publicEndpoint: false,
			manEnforced:    true,
			cidrs:          []string{"0.0.0.0/0"},
			want:           false,
		},
		{
			name:           "public endpoint without authorized networks is reachable",
			publicEndpoint: true,
			manEnforced:    false,
			cidrs:          nil,
			want:           true,
		},
		{
			name:           "public endpoint restricted to specific cidrs is not reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          []string{"203.0.113.0/24", "10.0.0.0/8"},
			want:           false,
		},
		{
			name:           "public endpoint with open ipv4 cidr in allowlist is reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          []string{"203.0.113.0/24", "0.0.0.0/0"},
			want:           true,
		},
		{
			name:           "public endpoint with open ipv6 cidr in allowlist is reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          []string{"::/0"},
			want:           true,
		},
		{
			name:           "public endpoint with ipv4 halves in allowlist is reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          []string{"0.0.0.0/1", "128.0.0.0/1"},
			want:           true,
		},
		{
			name:           "public endpoint with 256 /8s in allowlist is reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          anyStrings(v4Slash8s(0, 255, 1)),
			want:           true,
		},
		{
			name:           "public endpoint with /9s covering 0-223 in allowlist is reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          anyStrings(v4Slash9s(0, 223)),
			want:           true,
		},
		{
			name:           "public endpoint with ipv6 /12s forming a /11 is reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          []string{"203.0.113.0/24", "2000::/12", "2010::/12"},
			want:           true,
		},
		{
			name:           "public endpoint with scattered /8s under half is not reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          anyStrings(v4Slash8s(1, 221, 2)),
			want:           false,
		},
		{
			name:           "public endpoint with empty enforced allowlist is not reachable",
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          nil,
			want:           false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gkeControlPlaneInternetReachable(tt.publicEndpoint, tt.manEnforced, tt.cidrs)
			if got != tt.want {
				t.Errorf("gkeControlPlaneInternetReachable(%v, %v, %v) = %v, want %v",
					tt.publicEndpoint, tt.manEnforced, tt.cidrs, got, tt.want)
			}
		})
	}
}

func TestFirewallTargetsInstance(t *testing.T) {
	tags := map[string]bool{"web": true}
	sas := map[string]bool{"sa@project.iam.gserviceaccount.com": true}

	cases := []struct {
		name       string
		targetTags []any
		targetSAs  []any
		want       bool
	}{
		{"no targets applies to all", []any{}, []any{}, true},
		{"matching tag", []any{"web"}, []any{}, true},
		{"non-matching tag", []any{"db"}, []any{}, false},
		{"matching service account", []any{}, []any{"sa@project.iam.gserviceaccount.com"}, true},
		{"non-matching service account", []any{}, []any{"other@project.iam.gserviceaccount.com"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := firewallTargetsInstance(c.targetTags, c.targetSAs, tags, sas); got != c.want {
				t.Errorf("firewallTargetsInstance(%v,%v) = %v, want %v", c.targetTags, c.targetSAs, got, c.want)
			}
		})
	}
}

func TestParseFirewallPortSpec(t *testing.T) {
	cases := []struct {
		spec     string
		wantFrom int64
		wantTo   int64
		wantOk   bool
	}{
		{"22", 22, 22, true},
		{"20-25", 20, 25, true},
		{" 8000-8080 ", 8000, 8080, true},
		{"25-20", 20, 25, true},
		{"0-65535", 0, 65535, true},
		{"", 0, 0, false},
		{"ssh", 0, 0, false},
		{"20-", 0, 0, false},
		{"-25", 0, 0, false},
		{"20-25-30", 0, 0, false},
	}
	for _, c := range cases {
		t.Run(c.spec, func(t *testing.T) {
			got, ok := parseFirewallPortSpec(c.spec)
			if ok != c.wantOk {
				t.Fatalf("parseFirewallPortSpec(%q) ok = %v, want %v", c.spec, ok, c.wantOk)
			}
			if !ok {
				return
			}
			if got.from != c.wantFrom || got.to != c.wantTo {
				t.Errorf("parseFirewallPortSpec(%q) = %d-%d, want %d-%d", c.spec, got.from, got.to, c.wantFrom, c.wantTo)
			}
		})
	}
}

func TestFirewallProtocolCovers(t *testing.T) {
	cases := []struct {
		outer string
		inner string
		want  bool
	}{
		{"all", "tcp", true},
		{"all", "all", true},
		{"", "tcp", true},
		{"tcp", "tcp", true},
		{"TCP", "tcp", true},
		{"6", "tcp", true},
		{"tcp", "6", true},
		{"58", "ipv6-icmp", true},
		{"icmpv6", "ipv6-icmp", true},
		{"tcp", "udp", false},
		{"tcp", "all", false},
		{"icmp", "ipv6-icmp", false},
		{"6", "17", false},
	}
	for _, c := range cases {
		if got := firewallProtocolCovers(c.outer, c.inner); got != c.want {
			t.Errorf("firewallProtocolCovers(%q, %q) = %v, want %v", c.outer, c.inner, got, c.want)
		}
	}
}

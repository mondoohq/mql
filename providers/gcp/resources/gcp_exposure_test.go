// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/compute/v1"
)

func TestGkeControlPlaneInternetReachable(t *testing.T) {
	tests := []struct {
		name           string
		dnsExternal    bool
		publicEndpoint bool
		manEnforced    bool
		cidrs          []string
		want           bool
	}{
		{
			name:        "DNS endpoint allowing external traffic is reachable without a public endpoint",
			dnsExternal: true,
			want:        true,
		},
		{
			name:           "authorized networks do not restrict the DNS endpoint",
			dnsExternal:    true,
			publicEndpoint: true,
			manEnforced:    true,
			cidrs:          []string{"203.0.113.0/24"},
			want:           true,
		},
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
			got := gkeControlPlaneInternetReachable(tt.dnsExternal, tt.publicEndpoint, tt.manEnforced, tt.cidrs)
			if got != tt.want {
				t.Errorf("gkeControlPlaneInternetReachable(%v, %v, %v, %v) = %v, want %v",
					tt.dnsExternal, tt.publicEndpoint, tt.manEnforced, tt.cidrs, got, tt.want)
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

func TestFirewallProject(t *testing.T) {
	// Synthetic: URL shapes the compute API returns, and the unparseable case
	// the fallback is for.
	cases := []struct {
		name, networkUrl, want string
	}{
		{"host project from the network URL", "https://www.googleapis.com/compute/v1/projects/host/global/networks/shared", "host"},
		{"compute.googleapis.com form", "https://compute.googleapis.com/compute/v1/projects/host/global/networks/shared", "host"},
		{"empty URL falls back to the instance project", "", "svc"},
		{"unparseable URL falls back to the instance project", "projects//networks", "svc"},
		{"empty project segment falls back", "https://www.googleapis.com/compute/v1/projects//global/networks/shared", "svc"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := firewallProject(c.networkUrl, "svc"); got != c.want {
				t.Errorf("firewallProject(%q) = %q, want %q", c.networkUrl, got, c.want)
			}
		})
	}
}

func TestPairPolicyRules(t *testing.T) {
	// Synthetic: policy rules as compute returns them.
	openSSH := func(priority int64) *compute.FirewallPolicyRule {
		return &compute.FirewallPolicyRule{
			Priority:  priority,
			Action:    "allow",
			Direction: "INGRESS",
			Match: &compute.FirewallPolicyRuleMatcher{
				SrcIpRanges:   []string{"0.0.0.0/0"},
				Layer4Configs: []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "tcp", Ports: []string{"22"}}},
			},
		}
	}
	egress := &compute.FirewallPolicyRule{Priority: 10, Action: "allow", Direction: "EGRESS"}
	resA, resB, resC := "rule-a", "rule-b", "rule-c"

	t.Run("rules pair with resources by position, skipping nil rules", func(t *testing.T) {
		api := []*compute.FirewallPolicyRule{openSSH(100), nil, egress, openSSH(200)}
		rules, origins, ok := pairPolicyRules(api, []any{resA, resB, resC}, testTarget, 5)
		if !ok {
			t.Fatal("pairPolicyRules reported a mismatch for matching lists")
		}
		if len(rules) != 2 || len(origins) != 2 {
			t.Fatalf("got %d rules and %d origins, want 2 and 2", len(rules), len(origins))
		}
		if origins[0].resource != resA || origins[1].resource != resC {
			t.Errorf("origins = %v, want [rule-a rule-c]", origins)
		}
		if rules[0].ref != 5 || rules[1].ref != 6 {
			t.Errorf("refs = %d, %d, want 5, 6", rules[0].ref, rules[1].ref)
		}
	})

	t.Run("a count mismatch pairs nothing", func(t *testing.T) {
		api := []*compute.FirewallPolicyRule{openSSH(100), openSSH(200)}
		rules, origins, ok := pairPolicyRules(api, []any{resA}, testTarget, 0)
		if ok || rules != nil || origins != nil {
			t.Fatalf("pairPolicyRules = (%v, %v, %v), want a mismatch", rules, origins, ok)
		}
	})

	t.Run("a mismatched policy leaves a verdict it decides unknown, never false", func(t *testing.T) {
		// What fallbackChainParts builds on a mismatch: the policy becomes
		// unknown. Behind a VPC firewall with no rules, that policy alone
		// decides.
		parts := fwChainParts{
			vpc:              policy(),
			network:          []fwEvalPolicy{unknownFirewallPolicy()},
			enforcementOrder: "AFTER_CLASSIC_FIREWALL",
		}
		res := evaluateNicFirewalls(parts, true, false)
		if res.reachable.known {
			t.Errorf("reachable = %+v, want unknown", res.reachable)
		}
		if res.allowsIngress.known {
			t.Errorf("allowsIngress = %+v, want unknown", res.allowsIngress)
		}
	})
}

func TestGkeClusterControlPlaneInternetReachable(t *testing.T) {
	// Synthetic: a cluster without a public IP endpoint.
	private := func() *mqlGcpProjectGkeServiceCluster {
		return &mqlGcpProjectGkeServiceCluster{
			ControlPlanePublicEndpointEnabled: plugin.TValue[bool]{State: plugin.StateIsSet},
			ControlPlaneEndpoints: plugin.TValue[*mqlGcpProjectGkeServiceClusterControlPlaneEndpoints]{
				State: plugin.StateIsSet | plugin.StateIsNull,
			},
		}
	}

	got := private().GetControlPlaneInternetReachable()
	require.NoError(t, got.Error)
	assert.False(t, got.Data)

	c := private()
	c.ControlPlaneEndpoints = plugin.TValue[*mqlGcpProjectGkeServiceClusterControlPlaneEndpoints]{
		Data: &mqlGcpProjectGkeServiceClusterControlPlaneEndpoints{
			DnsAllowExternalTraffic: plugin.TValue[bool]{Data: true, State: plugin.StateIsSet},
		},
		State: plugin.StateIsSet,
	}
	got = c.GetControlPlaneInternetReachable()
	require.NoError(t, got.Error)
	assert.True(t, got.Data)
}

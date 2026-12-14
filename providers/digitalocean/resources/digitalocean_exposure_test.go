// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAddressesCoverInternet(t *testing.T) {
	cases := []struct {
		name      string
		addresses []string
		want      bool
	}{
		{"empty", nil, false},
		{"ipv4 any", []string{"0.0.0.0/0"}, true},
		{"ipv6 any", []string{"::/0"}, true},
		{"ipv6 any, non-canonical", []string{"::0/0"}, true},
		{"split ipv4 halves", []string{"128.0.0.0/1", "0.0.0.0/1"}, true},
		{"split ipv4 quarters with overlap", []string{"0.0.0.0/2", "64.0.0.0/2", "0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"}, true},
		{"ipv4 gap still leaves half the internet", []string{"0.0.0.0/2", "128.0.0.0/1"}, true},
		{"one ipv4 half", []string{"0.0.0.0/1"}, true},
		{"broad prefix that leaves addresses out", []string{"10.0.0.0/8"}, false},
		{"split ipv6 halves", []string{"::/1", "8000::/1"}, true},
		{"ipv6 half outside 2000::/3", []string{"8000::/1"}, false},
		{"ipv6 global unicast", []string{"2000::/3"}, true},
		{"256 /8s cover all of ipv4", v4Slash8s(0, 255, 1), true},
		{"448 /9s cover 0.0.0.0 through 223.255.255.255", v4Slash9s(0, 223), true},
		{"128 /9s span 0.0.0.0/2", v4Slash9s(0, 63), true},
		{"odd /8s cover half the routable space with no aligned /7", v4Slash8s(1, 223, 2), true},
		{"odd /8s one short of half", v4Slash8s(1, 221, 2), false},
		{"two /8s straddling a /7 boundary", []string{"1.0.0.0/8", "2.0.0.0/8"}, false},
		{"two /8s forming an aligned /7", []string{"2.0.0.0/8", "3.0.0.0/8"}, true},
		{"/8s inside multicast and reserved", v4Slash8s(224, 255, 1), false},
		{"private ranges", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, false},
		{"mixed families, ipv4 open", append(v4Slash8s(0, 255, 1), "2001:db8::/32"), true},
		{"mixed families, ipv6 open", append(v4Slash8s(1, 221, 2), "2000::/4", "3000::/4"), true},
		{"mixed families, both with gaps", append(v4Slash8s(1, 221, 2), "2000::/12", "2020::/12"), false},
		{"ipv6 /12s forming an aligned /11", []string{"2000::/12", "2010::/12"}, true},
		{"ipv6 /12s with a gap", []string{"2000::/12", "2020::/12"}, false},
		{"ipv6 every other /12 covers half of 2000::/3", v6OddSlash12s(), true},
		{"ipv6 hosts are ignored", []string{"2001:db8::1/128", "2001:db8::2/128"}, false},
		{"load balancer cidr prefixes on many /8s", prefixed("cidr:", v4Slash8s(0, 255, 1)), true},
		{"ipv4-mapped any", []string{"::ffff:0.0.0.0/96"}, true},
		{"load balancer cidr prefix", []string{"cidr:0.0.0.0/0"}, true},
		{"load balancer split cidr prefixes", []string{"cidr:0.0.0.0/1", "cidr:128.0.0.0/1"}, true},
		{"load balancer ip prefix", []string{"ip:203.0.113.10"}, false},
		{"host address", []string{"203.0.113.10"}, false},
		{"unspecified address", []string{"0.0.0.0"}, true},
		{"unspecified ipv6 address", []string{"::"}, true},
		{"padded", []string{" 0.0.0.0/0 "}, true},
		{"unparseable counts as open", []string{"not-an-address"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, addressesCoverInternet(c.addresses))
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

// v4Slash9s returns the two /9s of every /8 from first through last.
func v4Slash9s(first, last int) []string {
	out := []string{}
	for i := first; i <= last; i++ {
		out = append(out, fmt.Sprintf("%d.0.0.0/9", i), fmt.Sprintf("%d.128.0.0/9", i))
	}
	return out
}

// v6OddSlash12s returns every other /12 inside 2000::/3, 256 in all.
func v6OddSlash12s() []string {
	out := []string{}
	for i := 1; i < 512; i += 2 {
		out = append(out, fmt.Sprintf("%x::/12", 0x2000+i<<4))
	}
	return out
}

func prefixed(prefix string, list []string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		out = append(out, prefix+s)
	}
	return out
}

func TestDatabaseRuleOpensToInternet(t *testing.T) {
	cases := []struct {
		name     string
		ruleType string
		value    string
		want     bool
	}{
		{"ip_addr any v4", "ip_addr", "0.0.0.0/0", true},
		{"ip_addr any v6", "ip_addr", "::/0", true},
		{"ip_addr specific", "ip_addr", "203.0.113.0/24", false},
		{"droplet any-looking value", "droplet", "0.0.0.0/0", false}, // type scopes to a droplet, not a CIDR
		{"tag", "tag", "web", false},
		{"k8s", "k8s", "cluster-uuid", false},
		{"app", "app", "app-uuid", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, databaseRuleOpensToInternet(c.ruleType, c.value))
		})
	}
}

func TestDatabaseTrustedSourcesAllowAny(t *testing.T) {
	cases := []struct {
		name  string
		rules []any
		want  bool
	}{
		{"no rules means open", nil, true},
		{"empty rules means open", []any{}, true},
		{
			"only specific ip rules",
			[]any{
				map[string]any{"type": "ip_addr", "value": "203.0.113.10/32"},
				map[string]any{"type": "droplet", "value": "12345"},
			},
			false,
		},
		{
			"contains any-address ip rule",
			[]any{
				map[string]any{"type": "ip_addr", "value": "203.0.113.10/32"},
				map[string]any{"type": "ip_addr", "value": "0.0.0.0/0"},
			},
			true,
		},
		{
			"contains any-address ipv6 rule",
			[]any{
				map[string]any{"type": "ip_addr", "value": "::/0"},
			},
			true,
		},
		{
			"ip rules that together cover the internet",
			[]any{
				map[string]any{"type": "ip_addr", "value": "0.0.0.0/1"},
				map[string]any{"type": "ip_addr", "value": "128.0.0.0/1"},
			},
			true,
		},
		{
			"many narrow ip rules that together cover the internet",
			func() []any {
				out := []any{}
				for _, v := range v4Slash9s(0, 223) {
					out = append(out, map[string]any{"type": "ip_addr", "value": v})
				}
				return out
			}(),
			true,
		},
		{
			"only resource-scoped rules",
			[]any{
				map[string]any{"type": "tag", "value": "web"},
				map[string]any{"type": "k8s", "value": "cluster-uuid"},
			},
			false,
		},
		{
			"malformed entry ignored",
			[]any{
				"not-a-map",
				map[string]any{"type": "ip_addr", "value": "10.0.0.0/8"},
			},
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, databaseTrustedSourcesAllowAny(c.rules))
		})
	}
}

func TestLoadBalancerFirewallAllowsAny(t *testing.T) {
	cases := []struct {
		name  string
		allow []any
		deny  []any
		want  bool
	}{
		{"empty allow list permits all sources", nil, nil, true},
		{"empty slice permits all sources", []any{}, nil, true},
		{"specific allow CIDRs only", []any{"203.0.113.0/24", "198.51.100.7/32"}, nil, false},
		{"allow includes any-address v4", []any{"203.0.113.0/24", "0.0.0.0/0"}, nil, true},
		{"allow includes any-address v6", []any{"::/0"}, nil, true},
		{"non-string entry ignored", []any{42, "10.0.0.0/8"}, nil, false},
		{"cidr-prefixed any-address", []any{"cidr:0.0.0.0/0"}, nil, true},
		{"cidr-prefixed split halves", []any{"cidr:0.0.0.0/1", "cidr:128.0.0.0/1"}, nil, true},
		{"ip-prefixed host only", []any{"ip:198.51.100.7"}, nil, false},
		// Synthetic: deny entries win over allow entries, and over the implicit
		// allow-all of an empty allow list. The deny list used to be ignored.
		{"empty allow list, deny everything", nil, []any{"cidr:0.0.0.0/0", "cidr:::/0"}, false},
		{"empty allow list, deny all of ipv4 only", nil, []any{"cidr:0.0.0.0/0"}, true},
		{"allow any, deny everything in halves", []any{"cidr:0.0.0.0/0"}, []any{"cidr:0.0.0.0/1", "cidr:128.0.0.0/1"}, false},
		{"allow any, deny one host", []any{"cidr:0.0.0.0/0"}, []any{"ip:203.0.113.7"}, true},
		{"allow any, deny a private range", []any{"cidr:0.0.0.0/0"}, []any{"cidr:10.0.0.0/8"}, true},
		{"unparseable deny entry is ignored", []any{"cidr:0.0.0.0/0"}, []any{"cidr:bogus"}, true},
		// Synthetic: deny entries are read no wider than written, so none of
		// these can make the load balancer look closed.
		{"deny ip:0.0.0.0 is one host, not a wildcard", []any{"cidr:0.0.0.0/0"}, []any{"ip:0.0.0.0"}, true},
		{"unlabeled deny entry is ignored", []any{"cidr:0.0.0.0/0"}, []any{"0.0.0.0/0"}, true},
		{"deny prefix with host bits is ignored, not masked", []any{"cidr:0.0.0.0/0"}, []any{"cidr:10.1.2.3/0"}, true},
		{"deny ipv4-mapped prefix is ignored", []any{"cidr:0.0.0.0/0"}, []any{"cidr:::ffff:0.0.0.0/96"}, true},
		{"deny range is ignored", []any{"cidr:0.0.0.0/0"}, []any{"cidr:0.0.0.0-255.255.255.255"}, true},
		{"deny label is case-insensitive", []any{"cidr:0.0.0.0/0"}, []any{"CIDR:0.0.0.0/0"}, false},
		{"unparseable allow entry still honors the deny list", []any{"cidr:bogus"}, []any{"cidr:0.0.0.0/0", "cidr:::/0"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, loadBalancerFirewallAllowsAny(c.allow, c.deny))
		})
	}
}

func TestIngressRulesOpenAfterDeny(t *testing.T) {
	allow := func(protocol, ports string, addresses ...string) ingressRuleView {
		return ingressRuleView{protocol: protocol, ports: ports, action: "allow", addresses: addresses}
	}
	deny := func(protocol, ports string, addresses ...string) ingressRuleView {
		return ingressRuleView{protocol: protocol, ports: ports, action: "deny", addresses: addresses}
	}
	cases := []struct {
		name  string
		rules []ingressRuleView
		want  []bool
	}{
		// Synthetic: a single firewall, no deny rules.
		{"world-open allow", []ingressRuleView{allow("tcp", "22", "0.0.0.0/0")}, []bool{true}},
		{"restricted allow", []ingressRuleView{allow("tcp", "22", "203.0.113.0/24")}, []bool{false}},
		{"world-open deny alone is not open", []ingressRuleView{deny("tcp", "22", "0.0.0.0/0", "::/0")}, []bool{false}},
		{"unknown action is neither open nor subtracted",
			[]ingressRuleView{{protocol: "tcp", ports: "22", action: "block", addresses: []string{"0.0.0.0/0"}}, allow("tcp", "22", "0.0.0.0/0")},
			[]bool{false, true}},
		// Synthetic: firewall A allows, firewall B denies. The rules of every
		// firewall on the droplet are passed together.
		{"deny on another firewall closes the same port",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "22", "0.0.0.0/0")},
			[]bool{false, false}},
		{"deny listed before the allow it overrides",
			[]ingressRuleView{deny("tcp", "22", "0.0.0.0/0", "::/0"), allow("tcp", "22", "0.0.0.0/0", "::/0")},
			[]bool{false, false}},
		{"deny of ipv4 only leaves the ipv6 source open",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0", "::/0"), deny("tcp", "22", "0.0.0.0/0")},
			[]bool{true, false}},
		{"deny of both families closes a dual-stack allow",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0", "::/0"), deny("tcp", "22", "0.0.0.0/0", "::/0")},
			[]bool{false, false}},
		{"deny split into halves closes the allow",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "22", "0.0.0.0/1"), deny("tcp", "22", "128.0.0.0/1")},
			[]bool{false, false, false}},
		{"deny of a private range leaves the allow open",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "22", "10.0.0.0/8")},
			[]bool{true, false}},
		{"deny on another port leaves the allow open",
			[]ingressRuleView{allow("tcp", "443", "0.0.0.0/0"), deny("tcp", "22", "0.0.0.0/0")},
			[]bool{true, false}},
		{"deny on another protocol leaves the allow open",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("udp", "22", "0.0.0.0/0")},
			[]bool{true, false}},
		{"protocol match is case-insensitive",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("TCP", "22", "0.0.0.0/0")},
			[]bool{false, false}},
		{"deny action is case-insensitive",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), {protocol: "tcp", ports: "22", action: "DENY", addresses: []string{"0.0.0.0/0"}}},
			[]bool{false, false}},
		{"deny range containing the port closes it",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "20-30", "0.0.0.0/0")},
			[]bool{false, false}},
		{"deny on all ports closes it",
			[]ingressRuleView{allow("tcp", "8000-9000", "0.0.0.0/0"), deny("tcp", "all", "0.0.0.0/0")},
			[]bool{false, false}},
		{"deny 0 means all ports",
			[]ingressRuleView{allow("tcp", "all", "0.0.0.0/0"), deny("tcp", "0", "0.0.0.0/0")},
			[]bool{false, false}},
		{"icmp deny without ports closes icmp allow",
			[]ingressRuleView{allow("icmp", "", "0.0.0.0/0"), deny("icmp", "", "0.0.0.0/0")},
			[]bool{false, false}},
		{"deny covering part of the range leaves the rest open",
			[]ingressRuleView{allow("tcp", "all", "0.0.0.0/0"), deny("tcp", "22", "0.0.0.0/0")},
			[]bool{true, false}},
		{"deny overlapping without containing leaves the allow open",
			[]ingressRuleView{allow("tcp", "8000-9000", "0.0.0.0/0"), deny("tcp", "8500-9500", "0.0.0.0/0")},
			[]bool{true, false}},
		// Synthetic: deny sources are read no wider than written, so none of
		// these can make an allow rule look closed.
		{"deny of bare 0.0.0.0 is one host",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "22", "0.0.0.0")},
			[]bool{true, false}},
		{"deny prefix with host bits is ignored",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "22", "10.1.2.3/0")},
			[]bool{true, false}},
		{"deny by tag only subtracts no addresses",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "22")},
			[]bool{true, false}},
		{"deny with unreadable ports covers nothing",
			[]ingressRuleView{allow("tcp", "22", "0.0.0.0/0"), deny("tcp", "ssh", "0.0.0.0/0")},
			[]bool{true, false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, ingressRulesOpenAfterDeny(c.rules))
		})
	}
}

func TestPortSpan(t *testing.T) {
	cases := []struct {
		ports  string
		lo, hi int
		ok     bool
	}{
		{"22", 22, 22, true},
		{"8000-9000", 8000, 9000, true},
		{" 80 - 81 ", 80, 81, true},
		{"0", 1, 65535, true},
		{"all", 1, 65535, true},
		{"ALL", 1, 65535, true},
		{"", 1, 65535, true},
		{"9000-8000", 0, 0, false},
		{"70000", 0, 0, false},
		{"0-22", 0, 0, false},
		{"ssh", 0, 0, false},
		{"22-", 0, 0, false},
	}
	for _, c := range cases {
		t.Run(c.ports, func(t *testing.T) {
			lo, hi, ok := portSpan(c.ports)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.lo, lo)
			assert.Equal(t, c.hi, hi)
		})
	}
}

func TestStrictDenySources(t *testing.T) {
	got := strictDenySources([]string{
		"0.0.0.0/0", " ::/0 ", "203.0.113.7", "0.0.0.0",
		"10.1.2.3/0", "::ffff:0.0.0.0/96", "fe80::1%eth0", "bogus", "",
	})
	assert.Equal(t, []string{"0.0.0.0/0", "::/0", "203.0.113.7", "0.0.0.0"}, got)
}

// Synthetic: firewall ingress rules covering an allow overridden by a deny on
// the same firewall, an allow open to the internet, and an allow limited to a
// private range; no live account showed this.
func TestFirewallOpenIngressRules(t *testing.T) {
	mk := func(action, protocol, ports string, addresses ...string) *mqlDigitaloceanFirewallIngressRule {
		src := make([]any, len(addresses))
		for i, a := range addresses {
			src[i] = a
		}
		return &mqlDigitaloceanFirewallIngressRule{
			Action:          plugin.TValue[string]{Data: action, State: plugin.StateIsSet},
			Protocol:        plugin.TValue[string]{Data: protocol, State: plugin.StateIsSet},
			Ports:           plugin.TValue[string]{Data: ports, State: plugin.StateIsSet},
			SourceAddresses: plugin.TValue[[]any]{Data: src, State: plugin.StateIsSet},
		}
	}
	sshAllow := mk("allow", "tcp", "22", "0.0.0.0/0", "::/0")
	sshDeny := mk("deny", "tcp", "22", "0.0.0.0/0", "::/0")
	https := mk("allow", "tcp", "443", "0.0.0.0/0")
	private := mk("allow", "tcp", "80", "10.0.0.0/8")

	fw := &mqlDigitaloceanFirewall{
		IngressRules: plugin.TValue[[]any]{Data: []any{sshAllow, sshDeny, https, private}, State: plugin.StateIsSet},
	}
	open, err := fw.openIngressRules()
	require.NoError(t, err)
	assert.Equal(t, []any{https}, open)

	empty := &mqlDigitaloceanFirewall{IngressRules: plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}}
	open, err = empty.openIngressRules()
	require.NoError(t, err)
	assert.Empty(t, open)
}

// Synthetic: namespaces holding public, key-protected and no functions; no
// live account showed this.
func TestFunctionNamespaceIsPublic(t *testing.T) {
	action := func(public bool) *mqlDigitaloceanFunctionAction {
		return &mqlDigitaloceanFunctionAction{IsPublic: plugin.TValue[bool]{Data: public, State: plugin.StateIsSet}}
	}
	ns := func(actions ...any) *mqlDigitaloceanFunctionNamespace {
		return &mqlDigitaloceanFunctionNamespace{Functions: plugin.TValue[[]any]{Data: actions, State: plugin.StateIsSet}}
	}

	got, err := ns(action(false), action(true)).isPublic()
	require.NoError(t, err)
	assert.True(t, got)

	got, err = ns(action(false), action(false)).isPublic()
	require.NoError(t, err)
	assert.False(t, got)

	got, err = ns().isPublic()
	require.NoError(t, err)
	assert.False(t, got)
}

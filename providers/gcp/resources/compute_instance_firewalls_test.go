// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/compute/v1"
)

// Every case in this file is Synthetic: the rule sets are built to cover one
// step of the documented evaluation process; no target showed them.

const (
	testHostNetwork    = "https://www.googleapis.com/compute/v1/projects/host/global/networks/shared"
	testServiceNetwork = "https://www.googleapis.com/compute/v1/projects/svc/global/networks/shared"
)

var testTarget = fwTarget{
	networkKey:      computeRefKey(testHostNetwork),
	tags:            map[string]bool{"web": true},
	serviceAccounts: map[string]bool{"vm@svc.iam.gserviceaccount.com": true},
}

// rule builds an evaluation rule from a protocol spec such as "tcp:22",
// "tcp:20-30", "tcp" (every port) or "all".
func rule(priority int64, action fwAction, l4 string, sources ...string) fwEvalRule {
	entry := protocolPort{}
	proto, ports, hasPorts := cutColon(l4)
	entry.protocol = proto
	if hasPorts {
		entry.ports = []string{ports}
	}
	layer4, ok, _ := layer4FromEntries([]protocolPort{entry}, action)
	if !ok {
		panic("unreadable test rule " + l4)
	}
	return fwEvalRule{priority: priority, action: action, sources: sources, layer4: layer4, ref: -1}
}

func cutColon(s string) (string, string, bool) {
	for i := range s {
		if s[i] == ':' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func withRef(r fwEvalRule, ref int) fwEvalRule {
	r.ref = ref
	return r
}

func policy(rules ...fwEvalRule) fwEvalPolicy {
	return fwEvalPolicy{rules: rules}
}

func TestEvalChain_VpcRules(t *testing.T) {
	cases := []struct {
		name   string
		rules  []fwEvalRule
		v4, v6 bool
	}{
		{"allow from anywhere", []fwEvalRule{rule(1000, fwAllow, "tcp:22", "0.0.0.0/0")}, true, false},
		{"scoped allow", []fwEvalRule{rule(1000, fwAllow, "tcp:22", "10.0.0.0/8")}, false, false},
		{"lower-numbered deny shadows the allow", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, false, false},
		{"deny on the v4 halves shadows an allow from anywhere", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "0.0.0.0/1", "128.0.0.0/1"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, false, false},
		{"deny on one half leaves the other half open", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "0.0.0.0/1"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, true, false},
		{"allow ahead of a higher-numbered deny", []fwEvalRule{
			rule(2000, fwDeny, "tcp:22", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, true, false},
		{"deny wins at equal priority", []fwEvalRule{
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
			rule(1000, fwDeny, "tcp:22", "0.0.0.0/0"),
		}, false, false},
		{"deny on another port", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:443", "0.0.0.0/0"),
		}, true, false},
		{"deny on another protocol", []fwEvalRule{
			rule(500, fwDeny, "udp:22", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, true, false},
		{"IPv4 deny leaves the IPv6 half of a dual-stack allow", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0", "::/0"),
		}, false, true},
		{"narrow deny in front of a broad allow", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:1-1024", "0.0.0.0/0"),
		}, true, false},
		{"deny range covering the allowed port", []fwEvalRule{
			rule(500, fwDeny, "tcp:20-25", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, false, false},
		{"deny on all protocols", []fwEvalRule{
			rule(100, fwDeny, "all", "0.0.0.0/0"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
			rule(1100, fwAllow, "udp:53", "0.0.0.0/0"),
		}, false, false},
		{"deny with host bits set is not read as everything", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "10.1.2.3/0"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, true, false},
		{"deny on IPv4-mapped IPv6 is not read as all of IPv4", []fwEvalRule{
			rule(500, fwDeny, "tcp:22", "::ffff:0.0.0.0/96"),
			rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"),
		}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := evalChain([]fwEvalPolicy{policy(c.rules...)}, fwOptimistic)
			assert.Equal(t, c.v4, v.v4, "IPv4")
			assert.Equal(t, c.v6, v.v6, "IPv6")
		})
	}
}

// TestEvalChain_PerPortUnion pins that allow rules covering the same protocol
// and port are judged together: 4.0.0.0/8 and 5.0.0.0/8 make up the aligned
// /7 4.0.0.0/7, which admits the internet, while either /8 alone does not.
func TestEvalChain_PerPortUnion(t *testing.T) {
	cases := []struct {
		name  string
		rules []fwEvalRule
		open  bool
	}{
		{"split halves on the same port", []fwEvalRule{
			rule(1000, fwAllow, "tcp:22", "4.0.0.0/8"),
			rule(1001, fwAllow, "tcp:22", "5.0.0.0/8"),
		}, true},
		{"split halves on different ports", []fwEvalRule{
			rule(1000, fwAllow, "tcp:22", "4.0.0.0/8"),
			rule(1001, fwAllow, "tcp:443", "5.0.0.0/8"),
		}, false},
		{"a range plus a single port inside it", []fwEvalRule{
			rule(1000, fwAllow, "tcp:20-30", "4.0.0.0/8"),
			rule(1001, fwAllow, "tcp:22", "5.0.0.0/8"),
		}, true},
		{"all protocols plus one port", []fwEvalRule{
			rule(1000, fwAllow, "all", "4.0.0.0/8"),
			rule(1001, fwAllow, "tcp:443", "5.0.0.0/8"),
		}, true},
		{"a lone /8", []fwEvalRule{
			rule(1000, fwAllow, "tcp:22", "4.0.0.0/8"),
		}, false},
		{"split halves on different protocols", []fwEvalRule{
			rule(1000, fwAllow, "tcp:53", "4.0.0.0/8"),
			rule(1001, fwAllow, "udp:53", "5.0.0.0/8"),
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := evalChain([]fwEvalPolicy{policy(c.rules...)}, fwOptimistic)
			assert.Equal(t, c.open, v.v4)
		})
	}

	t.Run("both halves are reported, a lone /8 elsewhere is not", func(t *testing.T) {
		v := evalChain([]fwEvalPolicy{policy(
			withRef(rule(1000, fwAllow, "tcp:22", "4.0.0.0/8"), 0),
			withRef(rule(1001, fwAllow, "tcp:22", "5.0.0.0/8"), 1),
			withRef(rule(1002, fwAllow, "tcp:443", "6.0.0.0/8"), 2),
		)}, fwOptimistic)
		assert.Equal(t, []int{0, 1}, v.refs)
	})
}

func TestEvalChain_Hierarchy(t *testing.T) {
	vpcAllow := policy(rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"))
	vpcDeny := policy(rule(1000, fwDeny, "tcp:22", "0.0.0.0/0"))

	t.Run("a hierarchical deny ends the evaluation", func(t *testing.T) {
		v := evalChain([]fwEvalPolicy{policy(rule(10, fwDeny, "tcp:22", "0.0.0.0/0")), vpcAllow}, fwOptimistic)
		assert.False(t, v.v4)
	})
	t.Run("a hierarchical allow ends the evaluation", func(t *testing.T) {
		v := evalChain([]fwEvalPolicy{policy(rule(10, fwAllow, "tcp:22", "0.0.0.0/0")), vpcDeny}, fwOptimistic)
		assert.True(t, v.v4)
	})
	t.Run("goto_next hands the packet to the VPC rules", func(t *testing.T) {
		org := policy(
			rule(10, fwGotoNext, "tcp:22", "0.0.0.0/0"),
			rule(20, fwDeny, "tcp:22", "0.0.0.0/0"),
		)
		assert.True(t, evalChain([]fwEvalPolicy{org, vpcAllow}, fwOptimistic).v4)
		assert.False(t, evalChain([]fwEvalPolicy{org, vpcDeny}, fwOptimistic).v4)
	})
	t.Run("a policy with no matching rule passes the packet on", func(t *testing.T) {
		org := policy(rule(10, fwDeny, "tcp:3389", "0.0.0.0/0"))
		assert.True(t, evalChain([]fwEvalPolicy{org, vpcAllow}, fwOptimistic).v4)
	})
	t.Run("nothing allowing it meets the implied deny", func(t *testing.T) {
		assert.False(t, evalChain([]fwEvalPolicy{policy()}, fwOptimistic).v4)
	})
	t.Run("hierarchical policies that disagree by order leave the verdict unknown", func(t *testing.T) {
		parts := fwChainParts{
			hierarchy: []fwEvalPolicy{
				policy(rule(10, fwAllow, "tcp:22", "0.0.0.0/0")),
				policy(rule(10, fwDeny, "tcp:22", "0.0.0.0/0")),
			},
			vpc:              vpcDeny,
			enforcementOrder: "AFTER_CLASSIC_FIREWALL",
		}
		res := evaluateNicFirewalls(parts, true, false)
		assert.False(t, res.reachable.known)
		assert.False(t, res.allowsIngress.known)
	})
	t.Run("hierarchical policies that agree in every order are known", func(t *testing.T) {
		parts := fwChainParts{
			hierarchy: []fwEvalPolicy{
				policy(rule(10, fwGotoNext, "tcp:22", "0.0.0.0/0")),
				policy(rule(10, fwDeny, "tcp:22", "0.0.0.0/0")),
			},
			vpc:              vpcAllow,
			enforcementOrder: "AFTER_CLASSIC_FIREWALL",
		}
		res := evaluateNicFirewalls(parts, true, false)
		assert.Equal(t, fwOutcome{known: true, value: false}, res.reachable)
	})
	t.Run("system policies come after the hierarchy and before the VPC rules", func(t *testing.T) {
		parts := fwChainParts{
			system:           []fwEvalPolicy{policy(rule(10, fwDeny, "tcp:22", "0.0.0.0/0"))},
			vpc:              vpcAllow,
			enforcementOrder: "AFTER_CLASSIC_FIREWALL",
		}
		assert.Equal(t, fwOutcome{known: true, value: false}, evaluateNicFirewalls(parts, true, false).reachable)
	})
}

func TestEvaluateNicFirewalls_EnforcementOrder(t *testing.T) {
	parts := func(order string) fwChainParts {
		return fwChainParts{
			vpc:              policy(rule(1000, fwAllow, "tcp:22", "0.0.0.0/0")),
			network:          []fwEvalPolicy{policy(rule(100, fwDeny, "tcp:22", "0.0.0.0/0"))},
			enforcementOrder: order,
		}
	}
	assert.Equal(t, fwOutcome{known: true, value: true},
		evaluateNicFirewalls(parts("AFTER_CLASSIC_FIREWALL"), true, false).reachable,
		"the VPC allow decides before the network policy")
	assert.Equal(t, fwOutcome{known: true, value: false},
		evaluateNicFirewalls(parts("BEFORE_CLASSIC_FIREWALL"), true, false).reachable,
		"the network policy deny decides before the VPC rules")
	assert.False(t, evaluateNicFirewalls(parts(""), true, false).reachable.known,
		"an unread order that would decide the verdict leaves it unknown")

	agree := parts("")
	agree.network = []fwEvalPolicy{policy(rule(100, fwAllow, "tcp:22", "0.0.0.0/0"))}
	assert.Equal(t, fwOutcome{known: true, value: true}, evaluateNicFirewalls(agree, true, false).reachable,
		"an unread order that does not matter leaves the verdict known")
}

func TestEvaluateNicFirewalls_AddressFamilies(t *testing.T) {
	v4Only := fwChainParts{vpc: policy(rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"))}
	v6Only := fwChainParts{vpc: policy(rule(1000, fwAllow, "tcp:22", "::/0"))}

	res := evaluateNicFirewalls(v4Only, false, true)
	assert.Equal(t, fwOutcome{known: true, value: false}, res.reachable, "an IPv6-only interface is not reached through an IPv4 rule")
	assert.Equal(t, fwOutcome{known: true, value: true}, res.allowsIngress)

	res = evaluateNicFirewalls(v6Only, false, true)
	assert.Equal(t, fwOutcome{known: true, value: true}, res.reachable, "an IPv6-only interface is reached through an IPv6 rule")

	res = evaluateNicFirewalls(v6Only, true, false)
	assert.Equal(t, fwOutcome{known: true, value: false}, res.reachable, "an IPv4-only interface is not reached through an IPv6 rule")
}

func TestEvaluateNicFirewalls_UnknownPolicy(t *testing.T) {
	t.Run("an unread policy after a terminal allow does not matter", func(t *testing.T) {
		parts := fwChainParts{
			vpc:              policy(rule(1000, fwAllow, "tcp:22", "0.0.0.0/0")),
			network:          []fwEvalPolicy{unknownFirewallPolicy()},
			enforcementOrder: "AFTER_CLASSIC_FIREWALL",
		}
		assert.Equal(t, fwOutcome{known: true, value: true}, evaluateNicFirewalls(parts, true, false).reachable)
	})
	t.Run("unread VPC rules that would decide leave the verdict unknown", func(t *testing.T) {
		parts := fwChainParts{vpc: unknownFirewallPolicy()}
		assert.False(t, evaluateNicFirewalls(parts, true, false).reachable.known)
	})
	t.Run("unread VPC rules behind a terminal deny do not matter", func(t *testing.T) {
		parts := fwChainParts{
			hierarchy: []fwEvalPolicy{policy(rule(1, fwDeny, "all", "0.0.0.0/0", "::/0"))},
			vpc:       unknownFirewallPolicy(),
		}
		assert.Equal(t, fwOutcome{known: true, value: false}, evaluateNicFirewalls(parts, true, true).reachable)
	})
}

func TestPolicyEvalRule(t *testing.T) {
	allowSSH := func(mod func(r *compute.FirewallPolicyRule)) *compute.FirewallPolicyRule {
		r := &compute.FirewallPolicyRule{
			Priority:  1000,
			Action:    "allow",
			Direction: "INGRESS",
			Match: &compute.FirewallPolicyRuleMatcher{
				SrcIpRanges:   []string{"0.0.0.0/0"},
				Layer4Configs: []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "tcp", Ports: []string{"22"}}},
			},
		}
		if mod != nil {
			mod(r)
		}
		return r
	}

	t.Run("a plain allow rule takes part", func(t *testing.T) {
		r, ok := policyEvalRule(allowSSH(nil), testTarget, true, 0)
		require.True(t, ok)
		assert.Equal(t, fwAllow, r.action)
		assert.False(t, r.uncertain)
	})
	t.Run("apply_security_profile_group allows after inspection", func(t *testing.T) {
		r, ok := policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) { r.Action = "apply_security_profile_group" }), testTarget, true, 0)
		require.True(t, ok)
		assert.Equal(t, fwAllow, r.action)
	})
	t.Run("disabled and egress rules do not take part", func(t *testing.T) {
		for _, mod := range []func(r *compute.FirewallPolicyRule){
			func(r *compute.FirewallPolicyRule) { r.Disabled = true },
			func(r *compute.FirewallPolicyRule) { r.Direction = "EGRESS" },
		} {
			_, ok := policyEvalRule(allowSSH(mod), testTarget, true, 0)
			assert.False(t, ok)
		}
	})
	t.Run("target networks are compared by project and name", func(t *testing.T) {
		_, ok := policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.TargetResources = []string{testServiceNetwork}
		}), testTarget, true, 0)
		assert.False(t, ok, "a same-named network in the service project is another network")
		_, ok = policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.TargetResources = []string{"projects/host/global/networks/shared"}
		}), testTarget, true, 0)
		assert.True(t, ok, "a partial reference to the host network matches")
	})
	t.Run("target service accounts compose with the network", func(t *testing.T) {
		_, ok := policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.TargetResources = []string{testHostNetwork}
			r.TargetServiceAccounts = []string{"other@svc.iam.gserviceaccount.com"}
		}), testTarget, true, 0)
		assert.False(t, ok)
		_, ok = policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.TargetServiceAccounts = []string{"other@svc.iam.gserviceaccount.com"}
		}), testTarget, false, 0)
		assert.True(t, ok, "getEffectiveFirewalls already filtered the rule")
	})
	t.Run("target secure tags make the rule uncertain unless already filtered", func(t *testing.T) {
		tagged := allowSSH(func(r *compute.FirewallPolicyRule) {
			r.TargetSecureTags = []*compute.FirewallPolicyRuleSecureTag{{Name: "tagValues/1", State: "EFFECTIVE"}}
		})
		r, ok := policyEvalRule(tagged, testTarget, true, 0)
		require.True(t, ok)
		assert.True(t, r.uncertain)
		res := evaluateNicFirewalls(fwChainParts{vpc: policy(r)}, true, false)
		assert.False(t, res.reachable.known, "an allow that may or may not target the instance decides the verdict")

		r, ok = policyEvalRule(tagged, testTarget, false, 0)
		require.True(t, ok)
		assert.False(t, r.uncertain)
	})
	t.Run("an internet-only source with no ranges is every address", func(t *testing.T) {
		r, ok := policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.Match.SrcIpRanges = nil
			r.Match.SrcNetworkType = "INTERNET"
		}), testTarget, true, 0)
		require.True(t, ok)
		assert.True(t, evalChain([]fwEvalPolicy{policy(r)}, fwPessimistic).v4)
	})
	t.Run("a non-internet source type matches no internet traffic", func(t *testing.T) {
		_, ok := policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.Match.SrcNetworkType = "INTRA_VPC"
		}), testTarget, true, 0)
		assert.False(t, ok)
	})
	t.Run("geolocation sources on an allow may admit anything", func(t *testing.T) {
		r, ok := policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.Match.SrcIpRanges = nil
			r.Match.SrcRegionCodes = []string{"US"}
		}), testTarget, true, 0)
		require.True(t, ok)
		assert.True(t, evalChain([]fwEvalPolicy{policy(r)}, fwOptimistic).v4)
		assert.False(t, evalChain([]fwEvalPolicy{policy(r)}, fwPessimistic).v4)
	})
	t.Run("a deny with an unreadable layer 4 match matches nothing", func(t *testing.T) {
		_, ok := policyEvalRule(allowSSH(func(r *compute.FirewallPolicyRule) {
			r.Action = "deny"
			r.Match.Layer4Configs = nil
		}), testTarget, true, 0)
		assert.False(t, ok)
	})
}

func TestVpcFirewallEvalRule(t *testing.T) {
	in := func(network string) vpcFirewallInput {
		return vpcFirewallInput{
			network:   network,
			direction: "INGRESS",
			priority:  1000,
			allow:     true,
			layer4:    []protocolPort{{protocol: "tcp", ports: []string{"22"}}},
			sources:   []string{"0.0.0.0/0"},
		}
	}

	_, ok := vpcFirewallEvalRule(in(testServiceNetwork), testTarget, 0)
	assert.False(t, ok, "Shared VPC: a rule on the service project's same-named network does not apply")
	_, ok = vpcFirewallEvalRule(in(testHostNetwork), testTarget, 0)
	assert.True(t, ok, "Shared VPC: the host project's rule applies")

	tagged := in(testHostNetwork)
	tagged.targetTags = []any{"db"}
	_, ok = vpcFirewallEvalRule(tagged, testTarget, 0)
	assert.False(t, ok, "a rule for another tag does not apply")
	tagged.targetTags = []any{"web"}
	_, ok = vpcFirewallEvalRule(tagged, testTarget, 0)
	assert.True(t, ok)

	disabled := in(testHostNetwork)
	disabled.disabled = true
	_, ok = vpcFirewallEvalRule(disabled, testTarget, 0)
	assert.False(t, ok)

	egress := in(testHostNetwork)
	egress.direction = "EGRESS"
	_, ok = vpcFirewallEvalRule(egress, testTarget, 0)
	assert.False(t, ok)

	dest := in(testHostNetwork)
	dest.destinationRanges = []string{"203.0.113.0/24"}
	r, ok := vpcFirewallEvalRule(dest, testTarget, 0)
	require.True(t, ok)
	assert.True(t, r.uncertain, "a destination range may leave out the instance's address")

	unreadableDeny := in(testHostNetwork)
	unreadableDeny.allow = false
	unreadableDeny.layer4 = []protocolPort{{protocol: "tcp", ports: []string{"ssh"}}}
	_, ok = vpcFirewallEvalRule(unreadableDeny, testTarget, 0)
	assert.False(t, ok, "a deny whose ports cannot be read blocks nothing")

	unreadableAllow := in(testHostNetwork)
	unreadableAllow.layer4 = []protocolPort{{protocol: "tcp", ports: []string{"ssh"}}}
	r, ok = vpcFirewallEvalRule(unreadableAllow, testTarget, 0)
	require.True(t, ok)
	assert.True(t, r.matches(fwPoint{protocol: "tcp", port: 8080}), "an allow whose ports cannot be read covers every port")
}

func TestTrafficPoints(t *testing.T) {
	points := trafficPoints([]fwEvalPolicy{policy(
		rule(1, fwAllow, "tcp:20-30", "0.0.0.0/0"),
		rule(2, fwDeny, "6:22", "0.0.0.0/0"),
		rule(3, fwAllow, "all", "0.0.0.0/0"),
	)})
	assert.Equal(t, []fwPoint{
		{protocol: "tcp", port: 0},
		{protocol: "tcp", port: 20},
		{protocol: "tcp", port: 22},
		{protocol: "tcp", port: 23},
		{protocol: "tcp", port: 31},
		{protocol: fwOtherProtocol},
	}, points)
}

func TestPolicyAssociation(t *testing.T) {
	assocs := []any{
		map[string]any{"attachmentTarget": testServiceNetwork, "priority": float64(5)},
		map[string]any{"attachmentTarget": testHostNetwork, "priority": float64(1000)},
	}
	ok, prio := policyAssociation(assocs, computeRefKey(testHostNetwork))
	assert.True(t, ok)
	assert.Equal(t, int64(1000), prio)

	ok, _ = policyAssociation(assocs[:1], computeRefKey(testHostNetwork))
	assert.False(t, ok, "a same-named network in another project is not the instance's network")
	ok, _ = policyAssociation(nil, computeRefKey(testHostNetwork))
	assert.False(t, ok, "an unassociated policy enforces nothing")
}

func TestEffectiveChainParts(t *testing.T) {
	// Synthetic: a response in the documented shape of
	// instances.getEffectiveFirewalls.
	raw := `{
	  "firewalls": [
	    {"name": "allow-ssh", "network": "` + testHostNetwork + `", "direction": "INGRESS", "priority": 1000,
	     "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
	    {"name": "allow-db", "network": "` + testHostNetwork + `", "direction": "INGRESS", "priority": 1000,
	     "sourceRanges": ["0.0.0.0/0"], "targetTags": ["db"], "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}]}
	  ],
	  "firewallPolicys": [
	    {"name": "regional", "type": "NETWORK_REGIONAL", "priority": 10,
	     "rules": [{"priority": 100, "action": "deny", "direction": "INGRESS",
	                "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]}}]},
	    {"name": "global", "type": "NETWORK", "priority": 1000,
	     "rules": [{"priority": 100, "action": "goto_next", "direction": "INGRESS",
	                "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}}]},
	    {"name": "123456", "shortName": "org-policy", "type": "HIERARCHY",
	     "rules": [{"priority": 10, "action": "goto_next", "direction": "INGRESS",
	                "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}}]}
	  ]
	}`
	var resp compute.InstancesGetEffectiveFirewallsResponse
	require.NoError(t, json.Unmarshal([]byte(raw), &resp))

	parts, origins := effectiveChainParts(&resp, testTarget, "us-central1")
	require.Len(t, parts.vpc.rules, 1, "the rule for the db tag does not target the instance")
	assert.Equal(t, "allow-ssh", origins[parts.vpc.rules[0].ref].firewall.Name)
	require.Len(t, parts.hierarchy, 1)
	require.Len(t, parts.network, 2)
	assert.Equal(t, fwGotoNext, parts.network[0].rules[0].action, "the global policy comes before the regional one")
	assert.Equal(t, fwDeny, parts.network[1].rules[0].action)
	assert.Equal(t, "123456", origins[parts.hierarchy[0].rules[0].ref].policyRuleIdPrefix)
	assert.Equal(t, "projects/host/global/networks/shared/regions/us-central1/firewallPolicies/regional",
		origins[parts.network[1].rules[0].ref].policyRuleIdPrefix)

	parts.enforcementOrder = "AFTER_CLASSIC_FIREWALL"
	assert.Equal(t, fwOutcome{known: true, value: true}, evaluateNicFirewalls(parts, true, false).reachable,
		"the VPC allow decides ahead of the regional deny")
	parts.enforcementOrder = "BEFORE_CLASSIC_FIREWALL"
	assert.Equal(t, fwOutcome{known: true, value: false}, evaluateNicFirewalls(parts, true, false).reachable,
		"the regional deny decides ahead of the VPC allow")
}

func TestCombineOutcomes(t *testing.T) {
	known := func(v bool) fwOutcome { return fwOutcome{known: true, value: v} }
	unknown := fwOutcome{}
	assert.Equal(t, known(false), combineOutcomes(nil))
	assert.Equal(t, known(true), combineOutcomes([]fwOutcome{unknown, known(true)}))
	assert.Equal(t, unknown, combineOutcomes([]fwOutcome{known(false), unknown}))
	assert.Equal(t, known(false), combineOutcomes([]fwOutcome{known(false), known(false)}))
}

func TestPolicyRuleAction(t *testing.T) {
	for in, want := range map[string]fwAction{
		"allow":                        fwAllow,
		"ALLOW":                        fwAllow,
		"apply_security_profile_group": fwAllow,
		"deny":                         fwDeny,
		"goto_next":                    fwGotoNext,
	} {
		got, ok := policyRuleAction(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	_, ok := policyRuleAction("")
	assert.False(t, ok)
}

func TestLayer4FromEntries(t *testing.T) {
	ssh := fwPoint{protocol: "tcp", port: 22}
	web := fwPoint{protocol: "tcp", port: 8080}

	t.Run("an entry without ports is every port beside one with ports", func(t *testing.T) {
		for _, entries := range [][]protocolPort{
			{{protocol: "tcp", ports: []string{"22"}}, {protocol: "tcp"}},
			{{protocol: "tcp"}, {protocol: "tcp", ports: []string{"22"}}},
		} {
			l4, ok, unreadable := layer4FromEntries(entries, fwAllow)
			require.True(t, ok)
			assert.False(t, unreadable)
			r := fwEvalRule{layer4: l4}
			assert.True(t, r.matches(ssh))
			assert.True(t, r.matches(web), "tcp:[22] plus tcp:[] is every TCP port")
		}
	})
	t.Run("a deny is exactly what it lists", func(t *testing.T) {
		l4, ok, _ := layer4FromEntries([]protocolPort{{protocol: "tcp", ports: []string{"22", "ssh"}}}, fwDeny)
		require.True(t, ok)
		r := fwEvalRule{layer4: l4}
		assert.True(t, r.matches(ssh))
		assert.False(t, r.matches(web), "the unreadable port is dropped, not widened")

		_, ok, _ = layer4FromEntries([]protocolPort{{protocol: "tcp", ports: []string{"ssh"}}}, fwDeny)
		assert.False(t, ok)
		_, ok, _ = layer4FromEntries(nil, fwDeny)
		assert.False(t, ok)
		_, ok, _ = layer4FromEntries([]protocolPort{{protocol: "", ports: []string{"22"}}}, fwDeny)
		assert.False(t, ok, "an entry without a protocol is not read as every protocol")
	})
	t.Run("a goto_next that cannot be read widens and says so", func(t *testing.T) {
		l4, ok, unreadable := layer4FromEntries([]protocolPort{{protocol: "tcp", ports: []string{"ssh"}}}, fwGotoNext)
		require.True(t, ok)
		assert.True(t, unreadable)
		assert.True(t, fwEvalRule{layer4: l4}.matches(web))
	})
}

func TestLayer4DictEntries(t *testing.T) {
	// Synthetic: the allowed dicts a firewall resource carries.
	got := layer4DictEntries([]any{
		map[string]any{"ipProtocol": "tcp", "ports": []any{"22"}},
		map[string]any{"ipProtocol": "tcp", "ports": nil},
		map[string]any{"ipProtocol": "udp", "ports": []any{53.0}},
		"not a dict",
	})
	assert.Equal(t, []protocolPort{
		{protocol: "tcp", ports: []string{"22"}},
		{protocol: "tcp"},
		{protocol: "udp", ports: []string{"unreadable"}},
		{},
	}, got)
}

func TestFallbackOutcome(t *testing.T) {
	assert.Equal(t, fwOutcome{known: true, value: true}, fallbackOutcome(fwOutcome{known: true, value: true}),
		"an open answer stands")
	assert.Equal(t, fwOutcome{}, fallbackOutcome(fwOutcome{known: true, value: false}),
		"a closed answer may be undone by an unread hierarchical allow")
	assert.Equal(t, fwOutcome{}, fallbackOutcome(fwOutcome{}))
}

func TestEvaluateNicFirewalls_TooManyHierarchyPolicies(t *testing.T) {
	var hierarchy []fwEvalPolicy
	for range maxHierarchyPermutations + 1 {
		hierarchy = append(hierarchy, policy(rule(10, fwGotoNext, "all", "0.0.0.0/0")))
	}
	parts := fwChainParts{hierarchy: hierarchy, vpc: policy(rule(1000, fwAllow, "tcp:22", "0.0.0.0/0"))}
	res := evaluateNicFirewalls(parts, true, false)
	assert.False(t, res.reachable.known, "not every order was tried")
	assert.False(t, res.allowsIngress.known)

	parts.hierarchy = hierarchy[:maxHierarchyPermutations]
	assert.Equal(t, fwOutcome{known: true, value: true}, evaluateNicFirewalls(parts, true, false).reachable)
}

func TestPolicyEvalRule_Unresolved(t *testing.T) {
	gotoNext := &compute.FirewallPolicyRule{
		Priority:  10,
		Action:    "goto_next",
		Direction: "INGRESS",
		Match: &compute.FirewallPolicyRuleMatcher{
			SrcThreatIntelligences: []string{"iplist-known-malicious-ips"},
			Layer4Configs:          []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "all"}},
		},
	}
	r, ok := policyEvalRule(gotoNext, testTarget, false, 0)
	require.True(t, ok)
	assert.True(t, r.unresolvedSources, "a goto_next can carry sources it names but this code cannot resolve")

	// The org policy denies everything not handed on; the VPC rules allow.
	parts := fwChainParts{
		hierarchy: []fwEvalPolicy{policy(r, rule(20, fwDeny, "all", "0.0.0.0/0", "::/0"))},
		vpc:       policy(rule(1000, fwAllow, "tcp:22", "0.0.0.0/0")),
	}
	assert.False(t, evaluateNicFirewalls(parts, true, false).reachable.known,
		"whether the unresolved sources reach the VPC rules decides the verdict")

	unknownAction := &compute.FirewallPolicyRule{
		Priority:  10,
		Action:    "some_future_action",
		Direction: "INGRESS",
		Match: &compute.FirewallPolicyRuleMatcher{
			SrcIpRanges:   []string{"0.0.0.0/0"},
			Layer4Configs: []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "tcp", Ports: []string{"22"}}},
		},
	}
	r, ok = policyEvalRule(unknownAction, testTarget, false, 0)
	require.True(t, ok)
	assert.True(t, r.uncertain)
	assert.False(t, evaluateNicFirewalls(fwChainParts{system: []fwEvalPolicy{policy(r)}}, true, false).reachable.known,
		"an action this code does not know leaves the verdict unknown, not closed")
}

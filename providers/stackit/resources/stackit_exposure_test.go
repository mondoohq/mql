// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"slices"
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestNicsHavePublicIp(t *testing.T) {
	cases := []struct {
		name string
		nics []any
		want bool
	}{
		{"has public ip", []any{map[string]any{"publicIp": "203.0.113.5"}}, true},
		{"second nic has ip", []any{map[string]any{"publicIp": ""}, map[string]any{"publicIp": "203.0.113.5"}}, true},
		{"empty public ip", []any{map[string]any{"publicIp": ""}}, false},
		{"no public ip key", []any{map[string]any{"nicId": "x"}}, false},
		{"no nics", []any{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := nicsHavePublicIp(c.nics); got != c.want {
				t.Errorf("nicsHavePublicIp(%v) = %v, want %v", c.nics, got, c.want)
			}
		})
	}
}

func TestOpenIngressRuleIndexes(t *testing.T) {
	// Synthetic: 4.0.0.0/8 and 5.0.0.0/8 make up the aligned /7 4.0.0.0/7,
	// which admits the internet; either /8 alone does not.
	tcp := func(min, max int64, source string) ingressPortRule {
		return newIngressPortRule("tcp", min, max, source)
	}
	cases := []struct {
		name  string
		rules []ingressPortRule
		want  []int
	}{
		{"split halves on the same port", []ingressPortRule{tcp(22, 22, "4.0.0.0/8"), tcp(22, 22, "5.0.0.0/8")}, []int{0, 1}},
		{"split halves on different ports", []ingressPortRule{tcp(22, 22, "4.0.0.0/8"), tcp(443, 443, "5.0.0.0/8")}, []int{}},
		{"a range plus a single port", []ingressPortRule{tcp(20, 30, "4.0.0.0/8"), tcp(22, 22, "5.0.0.0/8")}, []int{0, 1}},
		{"all ports plus one port", []ingressPortRule{newIngressPortRule("", 0, 0, "4.0.0.0/8"), tcp(443, 443, "5.0.0.0/8")}, []int{0, 1}},
		{"a lone /8", []ingressPortRule{tcp(22, 22, "4.0.0.0/8")}, []int{}},
		{"split halves on different protocols", []ingressPortRule{tcp(53, 53, "4.0.0.0/8"), newIngressPortRule("udp", 53, 53, "5.0.0.0/8")}, []int{}},
		{"protocol number and name compare equal", []ingressPortRule{tcp(22, 22, "4.0.0.0/8"), newIngressPortRule("6", 22, 22, "5.0.0.0/8")}, []int{0, 1}},
		{"one rule from anywhere", []ingressPortRule{tcp(22, 22, "0.0.0.0/0"), tcp(443, 443, "10.0.0.0/8")}, []int{0}},
		{"a rule without a range", []ingressPortRule{tcp(22, 22, "")}, []int{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := openIngressRuleIndexes(c.rules)
			if !slices.Equal(got, c.want) {
				t.Errorf("openIngressRuleIndexes() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestNewIngressPortRule(t *testing.T) {
	// Synthetic: the port shapes a rule can carry.
	if r := newIngressPortRule("tcp", 0, 0, ""); !r.allPorts {
		t.Error("tcp 0-0 is every port")
	}
	if r := newIngressPortRule("icmp", 8, 0, ""); !r.allPorts {
		t.Error("icmp carries no ports")
	}
	if r := newIngressPortRule("TCP", 22, 0, ""); r.allPorts || r.from != 22 || r.to != 22 || r.protocol != "tcp" {
		t.Errorf("tcp 22 with no upper bound = %+v, want port 22", r)
	}
	if r := newIngressPortRule("tcp", 1, 65535, ""); !r.allPorts {
		t.Error("tcp 1-65535 is every port")
	}
}

func TestSecurityRuleOpenness(t *testing.T) {
	// Synthetic: the remote shapes a STACKIT security group rule can carry.
	const sg = "3f2b1a8e-0c6d-4e5f-9a7b-1c2d3e4f5a6b"
	cases := []struct {
		name                    string
		direction, ipRange, rsg string
		open, known             bool
	}{
		{"ingress any v4", "ingress", "0.0.0.0/0", "", true, true},
		{"ingress any v6", "ingress", "::/0", "", true, true},
		{"ingress half of v4", "ingress", "0.0.0.0/1", "", true, true},
		{"ingress private range", "ingress", "10.0.0.0/8", "", false, true},
		{"egress any", "egress", "0.0.0.0/0", "", false, true},
		{"ingress from a security group", "ingress", "", sg, false, true},
		{"ingress with no remote is undefined", "ingress", "", "", false, false},
		{"egress with no remote", "egress", "", "", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			open, known := securityRuleOpenness(c.direction, c.ipRange, c.rsg)
			if known != c.known || (known && open != c.open) {
				t.Errorf("securityRuleOpenness(%q, %q, %q) = (%v, %v), want (%v, %v)", c.direction, c.ipRange, c.rsg, open, known, c.open, c.known)
			}
		})
	}
}

func TestSkeControlPlaneInternetReachable(t *testing.T) {
	// Synthetic: control-plane settings an SKE cluster can report.
	cases := []struct {
		name        string
		scope       string
		aclEnabled  bool
		cidrs       []string
		want, known bool
	}{
		{"public, no acl", "PUBLIC", false, nil, true, true},
		{"scope not reported is public", "", false, nil, true, true},
		{"sna", "SNA", false, nil, false, true},
		{"sna ignores an open acl", "SNA", true, []string{"0.0.0.0/0"}, false, true},
		{"acl with an office range", "PUBLIC", true, []string{"203.0.113.0/24"}, false, true},
		{"acl with any", "PUBLIC", true, []string{"0.0.0.0/0"}, true, true},
		{"acl with halves", "", true, []string{"0.0.0.0/1", "128.0.0.0/1"}, true, true},
		{"enabled acl with no cidrs admits no client", "PUBLIC", true, nil, false, true},
		{"acl cidrs ignored when the acl is off", "PUBLIC", false, []string{"10.0.0.0/8"}, true, true},
		{"unknown scope", "unknown_default_open_api", false, nil, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, known := skeControlPlaneInternetReachable(c.scope, c.aclEnabled, c.cidrs)
			if known != c.known || (known && got != c.want) {
				t.Errorf("skeControlPlaneInternetReachable(%q, %v, %v) = (%v, %v), want (%v, %v)", c.scope, c.aclEnabled, c.cidrs, got, known, c.want, c.known)
			}
		})
	}
}

func TestAclAllowsAnyAddress(t *testing.T) {
	cases := []struct {
		name   string
		ranges []string
		want   bool
	}{
		{"empty list is open", nil, true},
		{"all-blank list is open", []string{"", "  "}, true},
		{"contains ipv4 default route", []string{"10.0.0.0/8", "0.0.0.0/0"}, true},
		{"contains ipv6 default route", []string{"::/0"}, true},
		{"restricted ranges only", []string{"10.0.0.0/8", "203.0.113.0/24"}, false},
		{"single restricted range", []string{"192.168.0.0/16"}, false},
		// Synthetic: halves that together cover the internet.
		{"ipv4 halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"whitespace around a default route", []string{" 0.0.0.0/0 "}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := aclAllowsAnyAddress(c.ranges); got != c.want {
				t.Errorf("aclAllowsAnyAddress(%v) = %v, want %v", c.ranges, got, c.want)
			}
		})
	}
}

func TestDictStrSlice(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want []string
	}{
		{"json array of strings", []any{"a", "b"}, []string{"a", "b"}},
		{"json array mixed", []any{"a", 1, "b"}, []string{"a", "b"}},
		{"string slice passthrough", []string{"x"}, []string{"x"}},
		{"comma separated", "10.0.0.0/8, 0.0.0.0/0", []string{"10.0.0.0/8", "0.0.0.0/0"}},
		{"single string", "0.0.0.0/0", []string{"0.0.0.0/0"}},
		{"blank string", "  ", nil},
		{"nil", nil, nil},
		{"other type", 42, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := dictStrSlice(c.in)
			if len(got) != len(c.want) {
				t.Fatalf("dictStrSlice(%v) = %v, want %v", c.in, got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("dictStrSlice(%v)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestDictBool(t *testing.T) {
	cases := []struct {
		in   any
		want bool
	}{
		{true, true},
		{false, false},
		{"true", true},
		{"TRUE", true},
		{"false", false},
		{"yes", false},
		{1, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := dictBool(c.in); got != c.want {
			t.Errorf("dictBool(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestLbAccessControlRanges(t *testing.T) {
	options := map[string]any{
		"accessControl": map[string]any{
			"allowedSourceRanges": []any{"0.0.0.0/0", "10.0.0.0/8"},
		},
	}
	got := lbAccessControlRanges(options)
	if len(got) != 2 || got[0] != "0.0.0.0/0" || got[1] != "10.0.0.0/8" {
		t.Errorf("lbAccessControlRanges = %v", got)
	}
	if r := lbAccessControlRanges(map[string]any{}); r != nil {
		t.Errorf("lbAccessControlRanges(empty) = %v, want nil", r)
	}
	if r := lbAccessControlRanges("not a map"); r != nil {
		t.Errorf("lbAccessControlRanges(scalar) = %v, want nil", r)
	}
}

func TestLbPrivateNetworkOnly(t *testing.T) {
	if !lbPrivateNetworkOnly(map[string]any{"privateNetworkOnly": true}) {
		t.Error("want private-network-only true")
	}
	if lbPrivateNetworkOnly(map[string]any{"privateNetworkOnly": false}) {
		t.Error("want private-network-only false")
	}
	if lbPrivateNetworkOnly(map[string]any{}) {
		t.Error("absent flag should be false")
	}
}

func TestLbExposure(t *testing.T) {
	openAcl := map[string]any{
		"accessControl": map[string]any{"allowedSourceRanges": []any{"0.0.0.0/0"}},
	}
	restrictedAcl := map[string]any{
		"accessControl": map[string]any{"allowedSourceRanges": []any{"10.0.0.0/8"}},
	}
	cases := []struct {
		name          string
		ext           string
		privateOnly   bool
		options       any
		wantReachable bool
		wantPublic    bool
		wantAllows    bool
	}{
		{"public + open acl", "203.0.113.5", false, openAcl, true, true, true},
		{"public + restricted acl", "203.0.113.5", false, restrictedAcl, false, true, false},
		{"public + no acl is open", "203.0.113.5", false, map[string]any{}, true, true, true},
		{"private network only", "203.0.113.5", true, openAcl, false, false, true},
		{"no external address", "", false, openAcl, false, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reachable, public, allows := lbExposure(c.ext, c.privateOnly, c.options)
			if reachable != c.wantReachable || public != c.wantPublic || allows != c.wantAllows {
				t.Errorf("lbExposure = (%v,%v,%v), want (%v,%v,%v)",
					reachable, public, allows, c.wantReachable, c.wantPublic, c.wantAllows)
			}
		})
	}
}

func TestDbaasInstanceReachable(t *testing.T) {
	cases := []struct {
		name   string
		params any
		want   bool
	}{
		{"public + open acl", map[string]any{"enable_public_access": true, "sgw_acl": "0.0.0.0/0"}, true},
		{"public + no acl", map[string]any{"enable_public_access": true}, true},
		{"public + restricted acl", map[string]any{"enable_public_access": true, "sgw_acl": "10.0.0.0/8"}, false},
		{"public string true", map[string]any{"enable_public_access": "true"}, true},
		{"explicit not public overrides an open acl", map[string]any{"enable_public_access": false, "sgw_acl": "0.0.0.0/0"}, false},
		{"explicit string false overrides an open acl", map[string]any{"enable_public_access": "false", "sgw_acl": "0.0.0.0/0"}, false},
		// The API does not send enable_public_access (no InstanceParameters
		// model declares it), so the verdict has to come from sgw_acl alone.
		// Reading the absent key as false made every instance unreachable.
		{"absent public flag + open acl is reachable", map[string]any{"sgw_acl": "0.0.0.0/0"}, true},
		{"absent public flag + restricted acl", map[string]any{"sgw_acl": "10.0.0.0/8"}, false},
		// Synthetic: the comma-separated form holding halves of the internet.
		{"comma-separated halves are open", map[string]any{"sgw_acl": "0.0.0.0/1,128.0.0.0/1"}, true},
		{"absent public flag + no acl is reachable", map[string]any{}, true},
		{"acl as list", map[string]any{"enable_public_access": true, "sgw_acl": []any{"::/0"}}, true},
		{"nil params", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := dbaasInstanceReachable(c.params); got != c.want {
				t.Errorf("dbaasInstanceReachable(%v) = %v, want %v", c.params, got, c.want)
			}
		})
	}
}

func TestFlexInstanceReachable(t *testing.T) {
	cases := []struct {
		name string
		acl  []any
		want bool
	}{
		{"empty acl is not flagged (no public-endpoint signal)", []any{}, false},
		{"contains default route", []any{"10.0.0.0/8", "0.0.0.0/0"}, true},
		{"restricted ranges only", []any{"10.0.0.0/8", "203.0.113.0/24"}, false},
		{"ipv6 default route", []any{"::/0"}, true},
		{"non-string entries ignored", []any{1, "192.168.0.0/16"}, false},
		{"non-string entries with default route still open", []any{1, "0.0.0.0/0"}, true},
		// Synthetic: halves that together cover the internet.
		{"ipv4 halves", []any{"0.0.0.0/1", "128.0.0.0/1"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := flexInstanceReachable(c.acl); got != c.want {
				t.Errorf("flexInstanceReachable(%v) = %v, want %v", c.acl, got, c.want)
			}
		})
	}
}

func TestFlexScopedReachable(t *testing.T) {
	public, sna, lower := "PUBLIC", "SNA", "public"
	open := []any{"0.0.0.0/0"}
	restricted := []any{"10.0.0.0/8"}
	cases := []struct {
		name  string
		scope *string
		acl   []any
		want  bool
	}{
		// Synthetic: v3 accessScope values as documented on the field; no live instance was checked.
		{"public scope with open acl", &public, open, true},
		{"public scope with restricted acl", &public, restricted, false},
		{"network area scope with open acl is not internet-reachable", &sna, open, false},
		{"scope compared case-insensitively", &lower, open, true},
		// Synthetic: the service reported no scope; the ACL alone decides, as before.
		{"unknown scope falls back to the acl", nil, open, true},
		{"unknown scope with restricted acl", nil, restricted, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := flexScopedReachable(c.scope, c.acl); got != c.want {
				t.Errorf("flexScopedReachable(%v, %v) = %v, want %v", c.scope, c.acl, got, c.want)
			}
		})
	}
}

func TestKnownAccessScope(t *testing.T) {
	// Synthetic: field states the accessScope accessor produces.
	set := &plugin.TValue[string]{Data: "SNA", State: plugin.StateIsSet}
	if got := knownAccessScope(set); got == nil || *got != "SNA" {
		t.Errorf("set scope: got %v, want SNA", got)
	}
	null := &plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
	if got := knownAccessScope(null); got != nil {
		t.Errorf("null scope: got %v, want nil", *got)
	}
	failed := &plugin.TValue[string]{Error: errors.New("forbidden")}
	if got := knownAccessScope(failed); got != nil {
		t.Errorf("failed scope read: got %v, want nil", *got)
	}
}

func TestAclInternetReachable(t *testing.T) {
	// Synthetic: ACL lists; no live account was checked.
	cases := []struct {
		name             string
		ranges           []string
		reachable, known bool
	}{
		{"empty list is unknown", nil, false, false},
		{"blank entries are unknown", []string{"", " "}, false, false},
		{"private range only", []string{"10.0.0.0/8", "192.168.0.0/16"}, false, true},
		{"single office address", []string{"203.0.113.10/32"}, false, true},
		{"any address", []string{"0.0.0.0/0"}, true, true},
		{"two halves cover the internet", []string{"0.0.0.0/1", "128.0.0.0/1"}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reachable, known := aclInternetReachable(tc.ranges)
			if reachable != tc.reachable || known != tc.known {
				t.Fatalf("aclInternetReachable(%v) = (%v, %v), want (%v, %v)", tc.ranges, reachable, known, tc.reachable, tc.known)
			}
		})
	}
}

func TestAclFieldReachable(t *testing.T) {
	// Synthetic: resolved ACL fields; no live account was checked.
	var field plugin.TValue[bool]
	got, err := aclFieldReachable(&plugin.TValue[[]any]{Data: []any{"0.0.0.0/0"}, State: plugin.StateIsSet}, &field)
	if err != nil || !got {
		t.Fatalf("open ACL: got (%v, %v), want (true, nil)", got, err)
	}

	field = plugin.TValue[bool]{}
	got, err = aclFieldReachable(&plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}, &field)
	if err != nil || got || field.State&plugin.StateIsNull == 0 {
		t.Fatalf("empty ACL: got (%v, %v, state %v), want null", got, err, field.State)
	}

	field = plugin.TValue[bool]{}
	boom := errors.New("acl read failed")
	if _, err := aclFieldReachable(&plugin.TValue[[]any]{Error: boom}, &field); !errors.Is(err, boom) {
		t.Fatalf("failed ACL read: got %v, want %v", err, boom)
	}
}

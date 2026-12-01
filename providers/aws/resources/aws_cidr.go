// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/netip"
	"slices"
	"strings"

	"go.mondoo.com/mql/utils/netx"
)

// cidrEntryIsPublic reports whether a network ACL entry's source admits the
// internet, as netx judges it. An entry carries either an IPv4 or an IPv6
// block, never both.
func cidrEntryIsPublic(cidrBlock, ipv6CidrBlock string) bool {
	return netx.CoversInternet(cidrBlock, ipv6CidrBlock)
}

// portRule is one security group rule as openPortGroups reads it.
type portRule struct {
	// protocol is normalized (normalizeProtocol); protocolAll matches every
	// protocol.
	protocol string
	// allPorts is true for a rule matching every port of its protocol, or a
	// protocol without ports; from and to are ignored then.
	allPorts bool
	from, to int64
	// sources are the address ranges the rule admits.
	sources []string
}

// newPortRule builds a portRule from a security group rule's protocol, port
// fields and address ranges.
func newPortRule(protocol string, fromPort, toPort int64, sources []string) portRule {
	r := portRule{protocol: normalizeProtocol(protocol), sources: sources, allPorts: true}
	if ports, ok := securityGroupRulePorts(protocol, fromPort, toPort); ok && !ports.all &&
		(ports.from != 0 || ports.to != maxPort) {
		r.allPorts = false
		r.from, r.to = ports.from, ports.to
	}
	return r
}

// openPortGroups returns, for every port some rules open to the internet, the
// indexes of the rules covering that port. Rules are judged together, not one
// at a time: two rules on the same protocol and port, one for the lower and
// one for the upper half of a range, admit the internet between them.
//
// For each protocol, the candidate ports are the first port of every rule's
// range. The rules covering any port are the same as or a subset of those
// covering the nearest candidate at or below it, so checking candidates is
// enough. A port is open when the sources of every rule covering it, taken
// together, admit the internet as netx judges them. Identical groups are
// reported once.
func openPortGroups(rules []portRule) [][]int {
	protocols := []string{protocolAll}
	for _, r := range rules {
		if r.protocol != protocolAll && !slices.Contains(protocols, r.protocol) {
			protocols = append(protocols, r.protocol)
		}
	}
	var groups [][]int
	for _, proto := range protocols {
		var candidates []int
		for i, r := range rules {
			if r.protocol == protocolAll || r.protocol == proto {
				candidates = append(candidates, i)
			}
		}
		// -1 stands for a port only all-ports rules cover.
		ports := []int64{-1}
		for _, i := range candidates {
			if !rules[i].allPorts {
				ports = append(ports, rules[i].from)
			}
		}
		for _, port := range ports {
			var members []int
			var sources []string
			for _, i := range candidates {
				r := rules[i]
				if r.allPorts || (port >= r.from && port <= r.to) {
					members = append(members, i)
					sources = append(sources, r.sources...)
				}
			}
			if len(members) == 0 || !netx.CoversInternet(sources...) {
				continue
			}
			if !slices.ContainsFunc(groups, func(g []int) bool { return slices.Equal(g, members) }) {
				groups = append(groups, members)
			}
		}
	}
	return groups
}

// openRulesByPort returns the indexes of the rules that take part in some
// port's opening (openPortGroups), in ascending order.
func openRulesByPort(rules []portRule) []int {
	res := []int{}
	for _, g := range openPortGroups(rules) {
		for _, i := range g {
			if !slices.Contains(res, i) {
				res = append(res, i)
			}
		}
	}
	slices.Sort(res)
	return res
}

// pairedSources returns, for each rule, the sources to pair with the network
// ACL: for every port the rules open together (openPortGroups), the ranges
// internetSources selects from the union of the covering rules' ranges,
// attributed to the rules they came from. A rule that takes part in no open
// port, or whose ranges are not selected, gets none.
func pairedSources(rules []portRule) [][]string {
	res := make([][]string, len(rules))
	for _, group := range openPortGroups(rules) {
		var union []string
		for _, i := range group {
			union = append(union, rules[i].sources...)
		}
		selected := internetSources(union)
		for _, i := range group {
			for _, s := range rules[i].sources {
				if slices.Contains(selected, s) && !slices.Contains(res[i], s) {
					res[i] = append(res[i], s)
				}
			}
		}
	}
	return res
}

// internetSources returns the source ranges that carry the internet exposure
// of a set of ranges judged together (one open port's rules), for pairing each
// with the network ACL. It returns nothing unless their union admits the
// internet as netx judges it.
//
// For each address family whose ranges admit the internet, it returns the
// ranges that admit the internet on their own, so a private range listed beside
// 0.0.0.0/0 is not paired. When no range of that family does on its own (many
// narrower ranges that only add up), it returns every range of the family.
// Entries that do not parse as a prefix are left out.
func internetSources(sources []string) []string {
	set, _ := netx.ParseAddressSet(sources, netx.ParseOptions{})
	res := []string{}
	seen := map[string]bool{}
	for _, v4 := range []bool{true, false} {
		if v4 && !set.AdmitsInternetIPv4() || !v4 && !set.AdmitsInternetIPv6() {
			continue
		}
		var family, wide []string
		for _, s := range sources {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil || p.Addr().Is4() != v4 || seen[s] {
				continue
			}
			seen[s] = true
			family = append(family, s)
			if netx.CoversInternet(s) {
				wide = append(wide, s)
			}
		}
		if len(wide) > 0 {
			res = append(res, wide...)
		} else {
			res = append(res, family...)
		}
	}
	return res
}

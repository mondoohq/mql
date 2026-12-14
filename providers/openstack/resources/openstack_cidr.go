// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	"go.mondoo.com/mql/utils/netx"
)

// addressesAdmitInternet reports whether a list of address entries, taken
// together, admits the internet as netx judges it. Entries may be CIDRs,
// inclusive "first-last" ranges or bare addresses. Entries that are not strings
// or do not parse are left out.
func addressesAdmitInternet(entries []any) bool {
	strs := make([]string, 0, len(entries))
	for _, e := range entries {
		if s, ok := e.(string); ok {
			strs = append(strs, s)
		}
	}
	return netx.CoversInternet(strs...)
}

// portRule is one allow rule as openRulesByPort reads it.
type portRule struct {
	// anyProtocol is true for a rule matching every protocol; protocol is
	// ignored then.
	anyProtocol bool
	protocol    string
	// allPorts is true for a rule matching every port of its protocol;
	// from and to are ignored then.
	allPorts bool
	from, to int64
	// sources are the address entries the rule admits.
	sources []string
}

// openRulesByPort returns the indexes of the rules that open some port to the
// internet. Rules are judged together, not one at a time: two rules on the same
// protocol and port, one for 0.0.0.0/1 and one for 128.0.0.0/1, admit the
// internet between them.
//
// For each protocol, the candidate ports are the first port of every rule's
// range. The rules covering a port are the same as or a subset of those
// covering the nearest candidate at or below it, so checking candidates is
// enough. A port is open when the sources of every rule covering it, taken
// together, admit the internet as netx judges them; each of those rules is
// reported.
func openRulesByPort(rules []portRule) []int {
	protocols := []string{""}
	for _, r := range rules {
		if !r.anyProtocol && !slices.Contains(protocols, r.protocol) {
			protocols = append(protocols, r.protocol)
		}
	}
	open := map[int]bool{}
	for _, proto := range protocols {
		var candidates []int
		for i, r := range rules {
			if r.anyProtocol || (proto != "" && r.protocol == proto) {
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
			for _, i := range members {
				open[i] = true
			}
		}
	}
	res := make([]int, 0, len(open))
	for i := range open {
		res = append(res, i)
	}
	slices.Sort(res)
	return res
}

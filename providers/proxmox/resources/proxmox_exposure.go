// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/utils/netx"
)

// firewallRuleAllowsPublicIngress reports whether a Proxmox firewall rule
// permits inbound traffic from any source.
//
// Proxmox VE is on-prem virtualization, so "internet exposure" only maps
// meaningfully at the firewall-rule level: a rule that accepts inbound
// traffic from an unrestricted source opens whatever it guards (a VM,
// container, node, or the whole cluster) to every network the host bridge
// can reach. The predicate is true only when ALL of the following hold:
//
//   - the rule is enabled,
//   - it is an inbound rule (type == "in"); empty type also defaults to
//     inbound in PVE, but only ACCEPT verbs below qualify,
//   - the action accepts traffic (ACCEPT, case-insensitive),
//   - the source is unrestricted (see sourceIsAnywhere).
//
// Outbound rules, DROP/REJECT rules, disabled rules, group references, and
// rules scoped to a specific CIDR/IP/alias/IPset all return false. This is a
// pure function over already-cached rule fields — it makes no API calls.
func firewallRuleAllowsPublicIngress(ruleType, action, source string, enable bool) bool {
	if !enable {
		return false
	}

	t := strings.ToLower(strings.TrimSpace(ruleType))
	// Only inbound rules expose a target. PVE treats an empty type as an
	// inbound match, so accept "" as well; "out" and "group" do not. This
	// intentionally over-reports: a misconfigured rule with type="" and
	// action=ACCEPT is flagged as internet-exposed. For an exposure check that
	// is the safer direction — over-reporting beats silently missing a real
	// exposure. (See the "empty type defaults inbound" case in the test.)
	if t != "in" && t != "" {
		return false
	}

	if !strings.EqualFold(strings.TrimSpace(action), "ACCEPT") {
		return false
	}

	return sourceIsAnywhere(source)
}

// sourceIsAnywhere reports whether a Proxmox firewall rule source matches
// every address. The PVE firewall documents the source as a single IP
// address, an address range such as "20.34.101.207-201.3.9.99", a list of
// addresses and networks separated by commas, an IPset ("+name") or an alias
// (https://pve.proxmox.com/pve-docs/pve-firewall.5.html, "source"). The
// source matches every address when:
//
//   - it is empty, which PVE treats as "any", or a list holds an empty entry,
//   - its addresses, networks and ranges, taken together as netx reads them,
//     hold every IPv4 or every IPv6 address, such as 0.0.0.0/0, ::/0, or
//     0.0.0.0/1 plus 128.0.0.0/1. A bare "0.0.0.0" or "::" counts as every
//     address of its family.
//
// A reference to a named alias or IPset (e.g. "+myset" or "dc/myalias") is
// not resolved, and a negated entry ("!...") matches less than it names, so
// neither adds anything: a source made only of those is not "anywhere".
func sourceIsAnywhere(source string) bool {
	s := strings.TrimSpace(source)
	if s == "" {
		return true
	}

	var entries []string
	for _, part := range strings.Split(s, ",") {
		e := strings.TrimSpace(part)
		if e == "" {
			// An empty entry within a list behaves like an absent source.
			return true
		}
		if strings.HasPrefix(e, "+") || strings.HasPrefix(e, "!") {
			continue
		}
		entries = append(entries, e)
	}
	set, _ := netx.ParseAddressSet(entries, netx.ParseOptions{UnspecifiedIsAny: true})
	return set.ContainsAllAddresses()
}

// allowsPublicIngress is the generated resolver for
// proxmox.firewall.rule.allowsPublicIngress. It reads only fields already
// populated on the rule resource (type, action, source, enable) — no API
// call, no new permissions.
func (r *mqlProxmoxFirewallRule) allowsPublicIngress() (bool, error) {
	return firewallRuleAllowsPublicIngress(
		r.Type.Data,
		r.Action.Data,
		r.Source.Data,
		r.Enable.Data,
	), nil
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

// --- Pure helpers (table-tested in azure_exposure_test.go) ---

// isAnySourceTag reports whether a source address prefix is one of Azure's
// names for every source:
//   - "*" / "any"  wildcard, any source
//   - "internet"   the Azure "Internet" service tag (everything outside the VNet)
func isAnySourceTag(prefix string) bool {
	switch strings.ToLower(strings.TrimSpace(prefix)) {
	case "*", "any", "internet":
		return true
	}
	return false
}

// sourceEntries returns the address entries a list of source prefixes stands
// for: an any-source tag becomes every IPv4 and IPv6 address, and every other
// value is passed on for netx to read. Other service tags (VirtualNetwork,
// AzureLoadBalancer, ...) do not parse and so admit nothing.
func sourceEntries(prefixes []string) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if isAnySourceTag(p) {
			out = append(out, "0.0.0.0/0", "::/0")
			continue
		}
		out = append(out, p)
	}
	return out
}

// isInternetOpenSourcePrefix reports whether a single NSG source address prefix
// admits the internet on its own: an any-source tag, or a CIDR netx counts as
// admitting the internet (0.0.0.0/0, ::/0, or one as wide, such as 0.0.0.0/1).
// A source list can admit the internet without any single entry doing so; see
// prefixesCoverInternet.
func isInternetOpenSourcePrefix(prefix string) bool {
	return prefixesCoverInternet([]string{prefix})
}

// prefixesCoverInternet reports whether a set of source prefixes, taken
// together, admits the internet as netx judges it, with the any-source tags
// read as every address. The split-halves form ["0.0.0.0/1", "128.0.0.0/1"]
// counts, and so do narrower blocks adding up, for IPv4 and IPv6 alike.
func prefixesCoverInternet(prefixes []string) bool {
	return netx.CoversInternet(sourceEntries(prefixes)...)
}

// strictCoverage reports, per address family, whether a set of source
// prefixes read strictly holds every address of that family. It is the
// deny-side test: a deny rule shadows an allow only when its source certainly
// covers every address the allow admits, so its entries are never read wider
// than written. An any-source tag covers both families; a CIDR with host bits
// set, an IPv4-mapped IPv6 prefix, or anything that is not a CIDR or a single
// address is dropped. The families are judged apart, so a deny of 0.0.0.0/0
// says nothing about IPv6 sources.
func strictCoverage(prefixes []string) (all4, all6 bool) {
	var entries4, entries6 []string
	for _, p := range prefixes {
		s := strings.TrimSpace(p)
		if isAnySourceTag(s) {
			return true, true
		}
		var addr netip.Addr
		entry := ""
		if strings.Contains(s, "/") {
			if pfx, err := netip.ParsePrefix(s); err == nil && pfx == pfx.Masked() && !pfx.Addr().Is4In6() {
				addr, entry = pfx.Addr(), pfx.String()
			}
		} else if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && !a.Is4In6() {
			addr, entry = a, a.String()
		}
		switch {
		case entry == "":
		case addr.Is4():
			entries4 = append(entries4, entry)
		default:
			entries6 = append(entries6, entry)
		}
	}
	set4, _ := netx.ParseAddressSet(entries4, netx.ParseOptions{})
	set6, _ := netx.ParseAddressSet(entries6, netx.ParseOptions{})
	return set4.ContainsAllAddresses(), set6.ContainsAllAddresses()
}

// sourceFamilies reports which address families a rule's sources may admit
// anything from, as sourceEntries feeds them to netx: an any-source tag admits
// both, a CIDR or address its own family. An IPv4-mapped IPv6 prefix is IPv4
// only from /96 down, the point where netx unmaps it, and IPv6 otherwise. An
// entry this function cannot place in one family counts as both, so a deny
// must hold every address of both families to shadow it.
func sourceFamilies(prefixes []string) (v4, v6 bool) {
	for _, e := range sourceEntries(prefixes) {
		s := strings.TrimSpace(e)
		var is4 bool
		if pfx, err := netip.ParsePrefix(s); err == nil {
			addr := pfx.Addr()
			is4 = addr.Is4() || (addr.Is4In6() && pfx.Bits() >= 96)
		} else if a, err := netip.ParseAddr(s); err == nil {
			is4 = a.Unmap().Is4()
		} else {
			v4, v6 = true, true
			continue
		}
		if is4 {
			v4 = true
		} else {
			v6 = true
		}
	}
	return v4, v6
}

// denyCoversAllowSources reports whether a deny rule's source, read strictly,
// holds every address of each family the allow rule's sources admit.
func denyCoversAllowSources(deny, allow map[string]any) bool {
	v4, v6 := sourceFamilies(ruleSourcePrefixes(allow))
	if !v4 && !v6 {
		return false
	}
	all4, all6 := strictCoverage(ruleSourcePrefixes(deny))
	return (!v4 || all4) && (!v6 || all6)
}

// securityRuleAllowsInternetIngress reports whether a single NSG security rule
// opens inbound traffic to the public internet. A rule qualifies when it is an
// inbound Allow rule whose source (single prefix or any entry in the prefix
// list) is an internet-open source. Direction/access matching is
// case-insensitive to tolerate API casing variations.
func securityRuleAllowsInternetIngress(direction, access, sourcePrefix string, sourcePrefixes []string) bool {
	if !strings.EqualFold(strings.TrimSpace(direction), "Inbound") {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(access), "Allow") {
		return false
	}
	if isInternetOpenSourcePrefix(sourcePrefix) {
		return true
	}
	return prefixesCoverInternet(sourcePrefixes)
}

// securedByPerimeter reports a `publicNetworkAccess` of SecuredByPerimeter. A
// network security perimeter then decides who gets in, and its access rules
// replace the resource's own firewall, which is why every exposure verdict that
// reads the resource's rules reports null for it instead of an answer.
func securedByPerimeter(publicNetworkAccess string) bool {
	return strings.EqualFold(strings.TrimSpace(publicNetworkAccess), "SecuredByPerimeter")
}

// publicNetworkAccessEnabled interprets the Azure `publicNetworkAccess` string,
// which is "Enabled"/"Disabled" on most resources (and may be empty when the
// API omits it). Empty is treated as enabled because Azure defaults public
// access on when the property is not explicitly set to "Disabled".
func publicNetworkAccessEnabled(value string) bool {
	return !strings.EqualFold(strings.TrimSpace(value), "Disabled")
}

// firewallRangeEntries renders (start IP, end IP) pairs as the "first-last"
// entries netx reads. A pair with an unparseable or inverted range, or with
// endpoints of different families, does not parse there and admits nothing.
func firewallRangeEntries(ranges [][2]string) []string {
	out := make([]string, 0, len(ranges))
	for _, r := range ranges {
		start, end := strings.TrimSpace(r[0]), strings.TrimSpace(r[1])
		if start == "" || end == "" {
			continue
		}
		out = append(out, start+"-"+end)
	}
	return out
}

// firewallRangesAdmitInternet reports whether a server's database firewall
// rules, taken together, open it to the public internet as netx judges them.
//
// The rules are judged on the addresses they actually admit, not on the text
// of their endpoints, and they are judged as a SET. Both halves of that
// matter:
//
//   - Anchoring on the literal string "0.0.0.0" got single rules wrong in both
//     directions: 1.0.0.0 -> 255.255.255.255 is the whole routable internet and
//     read as closed, while 0.0.0.0 -> 0.0.0.1 is two addresses and read as
//     open.
//   - Judging one rule at a time missed the union: three rules reaching
//     0.0.0.0 -> 84.255.255.255, 85.0.0.0 -> 169.255.255.255 and
//     170.0.0.0 -> 255.255.255.255 are every address on the internet with no
//     catch-all rule to point at.
//
// The special "allow all Azure services" rule (0.0.0.0 -> 0.0.0.0) is NOT
// internet-open: it permits traffic only from Azure-internal service IPs. It
// is read as the single address it names, so it adds nothing to the measure
// either alone or alongside other rules.
//
// The two families are judged separately and either one is enough: a server can
// be tightly scoped on IPv4 and still admit the whole IPv6 internet.
func firewallRangesAdmitInternet(ranges [][2]string) bool {
	return netx.CoversInternet(firewallRangeEntries(ranges)...)
}

// firewallRuleAllowsAnyInternet reports whether a single database firewall rule
// opens the server to the public internet on its own. A server is judged on all
// of its rules together (see firewallRangesAdmitInternet); this is the one-rule
// form of the same question.
func firewallRuleAllowsAnyInternet(startIp, endIp string) bool {
	return firewallRangesAdmitInternet([][2]string{{startIp, endIp}})
}

// databaseInternetReachable combines the publicNetworkAccess gate with what the
// firewall rules admit. A database is internet-reachable only when public
// access is enabled AND the rules together permit an internet-wide source
// range.
//
// The rules are handed to firewallRangesAdmitInternet as a set rather than
// tested one at a time: a rule list that partitions the address space between
// its entries opens the server just as widely as a single catch-all, and
// per-rule judgement reported it as closed.
func databaseInternetReachable(publicNetworkAccess string, firewallRanges [][2]string) bool {
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false
	}
	return firewallRangesAdmitInternet(firewallRanges)
}

// aksApiServerInternetReachable reports whether an AKS API server is reachable
// from the public internet. It is reachable when the cluster is not private,
// public network access is not disabled, and no authorized-IP allowlist
// meaningfully restricts API access.
//
// An allowlist only counts as a restriction when it actually restricts
// something. Treating any non-empty list as a restriction meant a cluster
// allowlisted to 0.0.0.0/0 -- what several Terraform modules emit when the
// field cannot be left empty -- reported its API server as unreachable while it
// was open to the world. The same applies to a list written as the two IPv4
// halves.
func aksApiServerInternetReachable(enablePrivateCluster bool, publicNetworkAccess string, authorizedIPRanges []string) bool {
	if enablePrivateCluster {
		return false
	}
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false
	}
	if len(authorizedIPRanges) == 0 {
		return true
	}
	return prefixesCoverInternet(authorizedIPRanges)
}

// --- Resolvers ---

// ruleSourcePrefixes returns every source prefix an Azure effective-security-
// rule object names: the configured prefix(es) and the expanded set (service
// tags resolved to CIDRs). They describe the same source, so they are read
// together.
func ruleSourcePrefixes(rule map[string]any) []string {
	var prefixes []string
	if sp, ok := rule["sourceAddressPrefix"].(string); ok {
		prefixes = append(prefixes, sp)
	}
	for _, key := range []string{"sourceAddressPrefixes", "expandedSourceAddressPrefix"} {
		arr, ok := rule[key].([]any)
		if !ok {
			continue
		}
		for _, p := range arr {
			if s, ok := p.(string); ok {
				prefixes = append(prefixes, s)
			}
		}
	}
	return prefixes
}

// ruleSourceIsInternet reports whether an Azure effective-security-rule
// object's sources, taken together, admit the internet (prefixesCoverInternet).
// A source list can admit the internet without any single entry doing so.
func ruleSourceIsInternet(rule map[string]any) bool {
	return prefixesCoverInternet(ruleSourcePrefixes(rule))
}

// effectiveRuleAllowsInternetIngress reports whether a single Azure
// effective-security-rule object (the raw dict returned by a NIC's
// effectiveSecurityRules) is an inbound Allow rule open to any internet source.
func effectiveRuleAllowsInternetIngress(rule map[string]any) bool {
	direction, _ := rule["direction"].(string)
	if !strings.EqualFold(strings.TrimSpace(direction), "Inbound") {
		return false
	}
	access, _ := rule["access"].(string)
	if !strings.EqualFold(strings.TrimSpace(access), "Allow") {
		return false
	}
	return ruleSourceIsInternet(rule)
}

// ruleInt extracts an integer field from an effective-rule dict. JSON numbers
// decode as float64 through encoding/json, so both float64 and integer forms
// are accepted.
func ruleInt(rule map[string]any, key string) (int, bool) {
	switch v := rule[key].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	case int64:
		return int(v), true
	}
	return 0, false
}

// portInterval is an inclusive [lo, hi] port range.
type portInterval struct{ lo, hi int }

// rulePortIntervals reads a rule's destination port range(s) into intervals.
// "*", an empty value, or an absent value means all ports (0-65535). Both the
// single destinationPortRange and the destinationPortRanges list are read.
func rulePortIntervals(rule map[string]any) []portInterval {
	var out []portInterval
	add := func(s string) {
		s = strings.TrimSpace(s)
		// An empty string means "this form is not in use" (Azure populates
		// destinationPortRanges and leaves the singular empty, or vice versa),
		// not "all ports". Let the len(out) == 0 fallback below decide, so an
		// empty singular can't widen a deny rule to cover every port.
		if s == "" {
			return
		}
		if s == "*" {
			out = append(out, portInterval{0, 65535})
			return
		}
		if i := strings.IndexByte(s, '-'); i >= 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(s[:i]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(s[i+1:]))
			if err1 == nil && err2 == nil {
				out = append(out, portInterval{lo, hi})
			}
			return
		}
		if n, err := strconv.Atoi(s); err == nil {
			out = append(out, portInterval{n, n})
		}
	}
	if sp, ok := rule["destinationPortRange"].(string); ok {
		add(sp)
	}
	if arr, ok := rule["destinationPortRanges"].([]any); ok {
		for _, p := range arr {
			if s, ok := p.(string); ok {
				add(s)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, portInterval{0, 65535})
	}
	return out
}

// portsCover reports whether the deny intervals fully contain every allow
// interval (each allow interval must fall within a single deny interval).
func portsCover(deny, allow []portInterval) bool {
	for _, a := range allow {
		covered := false
		for _, d := range deny {
			if d.lo <= a.lo && a.hi <= d.hi {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// protocolCovers reports whether a deny rule's protocol covers an allow rule's
// protocol. "All"/"*"/"Any"/empty on the deny side covers every protocol.
//
// The effective-rules API emits "All" (armnetwork.EffectiveSecurityRuleProtocol
// is one of All, Tcp, Udp); the "*" and "Any" spellings come from the raw NSG
// rule model. Both are accepted so the helper works against either shape.
func protocolCovers(deny, allow string) bool {
	deny = strings.TrimSpace(deny)
	if deny == "" || deny == "*" || strings.EqualFold(deny, "Any") || strings.EqualFold(deny, "All") {
		return true
	}
	return strings.EqualFold(deny, strings.TrimSpace(allow))
}

// destAddressIsBroad reports whether a destination prefix covers all addresses.
func destAddressIsBroad(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "*" || s == "0.0.0.0/0" || s == "::/0"
}

// ruleDestPrefixes reads a rule's destination address prefix(es), reading both
// the single destinationAddressPrefix and the destinationAddressPrefixes list.
// An absent/empty destination means all addresses, represented as "*".
func ruleDestPrefixes(rule map[string]any) []string {
	var out []string
	if s, ok := rule["destinationAddressPrefix"].(string); ok && strings.TrimSpace(s) != "" {
		out = append(out, s)
	}
	if arr, ok := rule["destinationAddressPrefixes"].([]any); ok {
		for _, p := range arr {
			if s, ok := p.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		out = []string{"*"}
	}
	return out
}

// destCovers reports whether a deny rule's destination covers an allow rule's
// destination: every one of the allow rule's destinations must be an
// all-addresses prefix on the deny side or equal to one of the deny rule's
// destinations. Both the single and plural forms are read on each side. When a
// destination is not covered we conservatively report false, leaving the allow
// rule un-shadowed (a security audit should err toward reporting exposure
// rather than hiding it).
func destCovers(deny, allow map[string]any) bool {
	denyDests := ruleDestPrefixes(deny)
	covers := func(target string) bool {
		for _, d := range denyDests {
			if destAddressIsBroad(d) || strings.EqualFold(d, target) {
				return true
			}
		}
		return false
	}
	for _, a := range ruleDestPrefixes(allow) {
		if !covers(a) {
			return false
		}
	}
	return true
}

// denyDominatesAllow reports whether a higher-priority Deny rule fully shadows
// an Allow rule for internet ingress: it must cover the Allow's protocol,
// destination ports, and destination address.
func denyDominatesAllow(deny, allow map[string]any) bool {
	dproto, _ := deny["protocol"].(string)
	aproto, _ := allow["protocol"].(string)
	if !protocolCovers(dproto, aproto) {
		return false
	}
	if !portsCover(rulePortIntervals(deny), rulePortIntervals(allow)) {
		return false
	}
	return destCovers(deny, allow)
}

// nsgAllowsInternetIngress reports whether a single NSG's effective rules admit
// inbound traffic from the internet, honoring rule priority, and returns the
// Allow rules through which they do.
//
// An inbound Allow rule survives when no higher-priority (lower-numbered)
// inbound Deny rule dominates it (same protocol, destination ports, and
// destination) while holding every address of each family the Allow's sources
// admit (denyCoversAllowSources), so a Deny of 0.0.0.0/0 never hides an Allow
// from ::/0.
//
// A Deny is read strictly (strictCoverage): one whose source is a non-internet
// tag (VirtualNetwork, AzureLoadBalancer), a private CIDR, or only part of the
// address space does not block internet-sourced traffic for certain, so it
// never shadows an Allow here.
//
// The surviving Allow rules are then judged together per protocol and
// destination port (nsgOpenRulesByPort): a port is open when the sources of the
// surviving rules covering it, taken together, admit the internet. Each rule
// taking part in an open port is returned. When nothing is open the group
// admits nothing (Azure's default DenyAllInbound applies).
func nsgAllowsInternetIngress(rules []map[string]any) (bool, []map[string]any) {
	type prioritized struct {
		rule  map[string]any
		prio  int
		allow bool
	}
	var inbound []prioritized
	for _, r := range rules {
		dir, _ := r["direction"].(string)
		if !strings.EqualFold(strings.TrimSpace(dir), "Inbound") {
			continue
		}
		access, _ := r["access"].(string)
		allow := strings.EqualFold(strings.TrimSpace(access), "Allow")
		if !allow {
			if all4, all6 := strictCoverage(ruleSourcePrefixes(r)); !all4 && !all6 {
				continue
			}
		}
		prio, ok := ruleInt(r, "priority")
		if !ok {
			prio = int(^uint(0) >> 1) // unknown priority sorts last
		}
		inbound = append(inbound, prioritized{rule: r, prio: prio, allow: allow})
	}
	sort.SliceStable(inbound, func(i, j int) bool {
		return inbound[i].prio < inbound[j].prio
	})

	var surviving []map[string]any
	for i, a := range inbound {
		if !a.allow {
			continue
		}
		shadowed := false
		for j := range i {
			d := inbound[j]
			if d.allow {
				continue
			}
			if denyDominatesAllow(d.rule, a.rule) && denyCoversAllowSources(d.rule, a.rule) {
				shadowed = true
				break
			}
		}
		if !shadowed {
			surviving = append(surviving, a.rule)
		}
	}

	portRules := make([]nsgPortRule, 0, len(surviving))
	for _, r := range surviving {
		protocol, _ := r["protocol"].(string)
		portRules = append(portRules, nsgPortRule{
			protocol: protocol,
			ports:    rulePortIntervals(r),
			sources:  sourceEntries(ruleSourcePrefixes(r)),
		})
	}
	var open []map[string]any
	for _, i := range nsgOpenRulesByPort(portRules) {
		open = append(open, surviving[i])
	}
	return len(open) > 0, open
}

// nsgPortRule is one Allow rule as nsgOpenRulesByPort reads it.
type nsgPortRule struct {
	// protocol is the rule's protocol; "*", "Any", "All" or empty matches
	// every protocol.
	protocol string
	ports    []portInterval
	// sources are the address entries the rule admits (sourceEntries).
	sources []string
}

// nsgOpenRulesByPort returns the indexes of the rules that open some port to
// the internet, in ascending order. For each protocol, the candidate ports are
// the first port of every interval of every rule; the rules covering any port
// are the same as or a subset of those covering the nearest candidate at or
// below it. A port is open when the sources of every rule covering it, taken
// together, admit the internet as netx judges them, and each of those rules is
// reported.
func nsgOpenRulesByPort(rules []nsgPortRule) []int {
	anyProtocol := func(p string) bool {
		p = strings.TrimSpace(p)
		return p == "" || p == "*" || strings.EqualFold(p, "Any") || strings.EqualFold(p, "All")
	}
	protocols := []string{""}
	for _, r := range rules {
		p := strings.ToLower(strings.TrimSpace(r.protocol))
		if !anyProtocol(p) && !slices.Contains(protocols, p) {
			protocols = append(protocols, p)
		}
	}
	open := map[int]bool{}
	for _, proto := range protocols {
		var candidates []int
		for i, r := range rules {
			if anyProtocol(r.protocol) || (proto != "" && strings.EqualFold(strings.TrimSpace(r.protocol), proto)) {
				candidates = append(candidates, i)
			}
		}
		var ports []int
		for _, i := range candidates {
			for _, iv := range rules[i].ports {
				ports = append(ports, iv.lo)
			}
		}
		// Many rules often start at the same port; judge each port once.
		slices.Sort(ports)
		ports = slices.Compact(ports)
		for _, port := range ports {
			var members []int
			var sources []string
			for _, i := range candidates {
				if slices.ContainsFunc(rules[i].ports, func(iv portInterval) bool { return iv.lo <= port && port <= iv.hi }) {
					members = append(members, i)
					sources = append(sources, rules[i].sources...)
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

// exposureVerdict is one exposure answer: the value, and whether it was
// actually determined. An undetermined verdict is reported as null rather than
// as false. A read that was refused, throttled, or impossible must never assert
// that a resource is protected, and false is exactly that assertion: a policy
// written as "not reachable from the internet" passes on it.
type exposureVerdict struct {
	value bool
	known bool
}

// exposureObservations is what the exposure walk actually observed, kept apart
// from the verdicts so the judgement is a pure function of it.
type exposureObservations struct {
	// hasPublicIp is read from the resource's own interfaces and is always
	// authoritative: the addresses are already cached on the VM.
	hasPublicIp bool
	// behindPublicLb and loadBalancersEvaluated pair a value with whether the
	// load-balancer listing could be read at all.
	behindPublicLb         bool
	loadBalancersEvaluated bool
	// sgAllowsIngress and nsgsEvaluated pair the OR across the NICs with
	// whether every NIC's effective rules came back authoritatively.
	sgAllowsIngress bool
	nsgsEvaluated   bool
}

// exposureVerdicts are the answers the exposure resource reports.
type exposureVerdicts struct {
	internetReachable          exposureVerdict
	behindPublicLoadBalancer   exposureVerdict
	securityGroupAllowsIngress exposureVerdict
}

// resolveExposureVerdicts turns the observations into verdicts, deciding for
// each one whether the answer was determined.
//
// The determinations are finer than "some read failed, so nothing is known",
// because each verdict has a side that a single observation settles on its own:
//
//   - securityGroupAllowsIngress is an OR across the NICs, so one NIC that
//     admits internet ingress makes it true no matter how many other NICs went
//     unread. Only a false is provisional.
//   - Traffic arriving is "public IP OR behind a public load balancer", so a
//     public IP settles it even when the load-balancer listing failed.
//   - internetReachable is an AND, so either half being a determined false
//     settles it. A deallocated VM with no public address and no load balancer
//     in front of it is genuinely unreachable, and stays a plain false even
//     though its effective rules could not be computed.
//
// What is left is the case this exists for: the machine can be reached and
// nothing authoritative is known about what filters it. That reports null.
func resolveExposureVerdicts(obs exposureObservations) exposureVerdicts {
	sg := exposureVerdict{
		value: obs.sgAllowsIngress,
		known: obs.nsgsEvaluated || obs.sgAllowsIngress,
	}
	lb := exposureVerdict{
		value: obs.behindPublicLb && obs.loadBalancersEvaluated,
		known: obs.loadBalancersEvaluated,
	}
	arrives := exposureVerdict{
		value: obs.hasPublicIp || lb.value,
		known: obs.hasPublicIp || lb.known,
	}

	reachable := exposureVerdict{value: arrives.value && sg.value}
	reachable.known = (arrives.known && sg.known) ||
		(arrives.known && !arrives.value) ||
		(sg.known && !sg.value)

	return exposureVerdicts{
		internetReachable:          reachable,
		behindPublicLoadBalancer:   lb,
		securityGroupAllowsIngress: sg,
	}
}

// noNsgAdmitsInternet decides whether a network interface with no NSG on itself
// or its subnet admits the internet, from the SKU names of the public IPs and
// public load balancers that lead to it.
//
// A Basic SKU public IP or load balancer is open to inbound traffic by default,
// so with no NSG nothing filters it. A Standard SKU one (and its successors,
// such as StandardV2) is closed to inbound traffic unless an NSG allows it, so
// with no NSG nothing gets through. A SKU that could not be read leaves the
// answer unknown unless another path is already Basic. With no public path at
// all the answer is a known false.
func noNsgAdmitsInternet(skus []string) (admits bool, known bool) {
	known = true
	for _, sku := range skus {
		switch {
		case strings.EqualFold(strings.TrimSpace(sku), "Basic"):
			return true, true
		case strings.TrimSpace(sku) == "":
			known = false
		}
	}
	return false, known
}

// publicIpSkus returns the SKU name of each public IP address resource, with an
// empty string for one whose SKU could not be read.
func publicIpSkus(publicIps []any) []string {
	skus := make([]string, 0, len(publicIps))
	for _, raw := range publicIps {
		ip, ok := raw.(*mqlAzureSubscriptionNetworkServiceIpAddress)
		if !ok {
			continue
		}
		sku := ip.GetSkuName()
		if sku.Error != nil {
			skus = append(skus, "")
			continue
		}
		skus = append(skus, sku.Data)
	}
	return skus
}

// rawVerdict renders a verdict for CreateResource: a determined verdict is its
// boolean, an undetermined one is null.
func rawVerdict(v exposureVerdict) *llx.RawData {
	if !v.known {
		return llx.NilData
	}
	return llx.BoolData(v.value)
}

// rawOpenIngressRules renders the surviving internet-open rules. An empty list
// says the NICs were examined and nothing admits internet traffic, so it is
// only reported when at least one NIC was examined: with no authoritative rule
// set anywhere and nothing found, the list is null instead.
//
// Rules that were found stay a list even when another NIC went unread. They
// were observed on an NSG Azure did answer for, and dropping them would hide a
// real finding to describe a gap the other fields already report.
func rawOpenIngressRules(openRules []any, nsgsEvaluated bool) *llx.RawData {
	if !nsgsEvaluated && len(openRules) == 0 {
		return llx.NilData
	}
	return llx.ArrayData(openRules, types.Dict)
}

// exposure builds the network-exposure summary for a VM from its already-cached
// public IPs and the effective security rules of its NICs.
//
// Inbound internet traffic must be admitted by every NSG in a NIC's effective
// chain (the subnet-level NSG and the NIC-level NSG are evaluated in sequence),
// so each NIC is evaluated per-NSG: the NIC admits internet ingress only when
// all of its effective NSGs do. The VM is exposed when any NIC admits it. A NIC
// that Azure reports as having no NSG at all is decided by the SKU of the
// public path (see noNsgAdmitsInternet): a Basic public IP or load balancer
// passes every inbound flow, while a Standard one blocks inbound traffic that
// no NSG allows. A NIC whose rules could not be computed (stopped VM,
// access denied) is skipped and clears securityGroupsEvaluated instead, so a
// "closed" verdict is never inferred from a failed lookup. Where the skipped
// read is what the answer turned on, internetReachable and
// securityGroupAllowsIngress report null instead of false -- Azure computes
// effective rules only for a NIC attached to a running VM, so stopping a VM
// used to flip both of them to false while its NSG still allowed 22/tcp from
// anywhere. Resolving effective rules is a live Azure call per NIC; it is only
// paid when exposure is queried.
//
// Rule priority is honored: within an NSG a higher-priority (lower-numbered)
// Deny rule shadows a lower-priority Allow-from-internet rule when it covers the
// same protocol, destination ports, and destination (see nsgAllowsInternetIngress).
//
// Azure Virtual Network Manager security admin rules are not evaluated: a NIC
// whose admin rules include inbound rules gets an undetermined verdict, and one
// whose admin rules are all outbound is judged by its NSGs (nicIngressVerdict).
func (a *mqlAzureSubscriptionComputeServiceVm) exposure() (*mqlAzureSubscriptionNetworkServiceExposure, error) {
	publicIps := a.GetPublicIpAddresses()
	if publicIps.Error != nil {
		return nil, publicIps.Error
	}
	hasPublicIp := len(publicIps.Data) > 0

	nics := a.GetNetworkInterfaces()
	if nics.Error != nil {
		return nil, nics.Error
	}

	securityGroupAllowsIngress := false
	// Every NIC must be evaluated authoritatively before a "closed" verdict
	// means anything; one degraded fetch makes the whole verdict provisional.
	nsgsEvaluated := true
	nicWithoutNsg := false
	openRules := []any{}
	for _, n := range nics.Data {
		nic, ok := n.(*mqlAzureSubscriptionNetworkServiceInterface)
		if !ok {
			continue
		}
		groups, evaluated, err := nic.effectiveNsgGroupsCached()
		if err != nil {
			return nil, err
		}
		if !evaluated {
			nsgsEvaluated = false
			continue
		}
		verdict := nicIngressVerdict(groups)
		switch {
		case verdict.noNsg:
			// Azure answered, and the NIC has no NSG on itself or its subnet.
			// Whether that admits the internet depends on the SKU of the
			// public path, decided once the load balancers are known.
			nicWithoutNsg = true
		case !verdict.known:
			nsgsEvaluated = false
		case verdict.admits:
			securityGroupAllowsIngress = true
			for _, r := range verdict.rules {
				openRules = append(openRules, r)
			}
		}
	}

	// The other way in. Azure's own reference architectures put the public IP on a
	// load balancer frontend and leave the machine's interface with a private
	// address only, so reading public IPs off the interfaces alone reports the
	// recommended topology as closed.
	loadBalancersEvaluated := true
	behindPublicLb, lbSkus, err := a.behindPublicLoadBalancer(nics.Data)
	if err != nil {
		// One unreadable listing must not turn into "closed". Drop the signal,
		// mark the verdict provisional, and say why.
		logLoadBalancerLookupFailure(a.Id.Data, err)
		behindPublicLb = false
		lbSkus = nil
		loadBalancersEvaluated = false
	}

	if nicWithoutNsg {
		skus := append(publicIpSkus(publicIps.Data), lbSkus...)
		admits, known := noNsgAdmitsInternet(skus)
		switch {
		case admits:
			securityGroupAllowsIngress = true
			openRules = append(openRules, map[string]any{
				"name":                     "NoNetworkSecurityGroup",
				"access":                   "Allow",
				"direction":                "Inbound",
				"protocol":                 "All",
				"sourceAddressPrefix":      "*",
				"destinationAddressPrefix": "*",
				"destinationPortRange":     "0-65535",
			})
		case !known:
			nsgsEvaluated = false
		}
	}

	verdicts := resolveExposureVerdicts(exposureObservations{
		hasPublicIp:            hasPublicIp,
		behindPublicLb:         behindPublicLb,
		loadBalancersEvaluated: loadBalancersEvaluated,
		sgAllowsIngress:        securityGroupAllowsIngress,
		nsgsEvaluated:          nsgsEvaluated,
	})

	res, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionNetworkServiceExposure, map[string]*llx.RawData{
		"__id":                       llx.StringData("azure.subscription.computeService.vm/" + a.Id.Data + "/exposure"),
		"internetReachable":          rawVerdict(verdicts.internetReachable),
		"hasPublicIp":                llx.BoolData(hasPublicIp),
		"behindPublicLoadBalancer":   rawVerdict(verdicts.behindPublicLoadBalancer),
		"securityGroupAllowsIngress": rawVerdict(verdicts.securityGroupAllowsIngress),
		"securityGroupsEvaluated":    llx.BoolData(nsgsEvaluated && loadBalancersEvaluated),
		"openIngressRules":           rawOpenIngressRules(openRules, nsgsEvaluated),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionNetworkServiceExposure), nil
}

// sqlFirewallRanges collects (startIp, endIp) pairs from a list of MQL SQL
// firewall-rule resources, ignoring rules whose accessor lookups error.
func sqlFirewallRanges(rules []any) [][2]string {
	out := make([][2]string, 0, len(rules))
	for _, r := range rules {
		fr, ok := r.(*mqlAzureSubscriptionSqlServiceFirewallrule)
		if !ok {
			continue
		}
		out = append(out, [2]string{fr.GetStartIpAddress().Data, fr.GetEndIpAddress().Data})
	}
	return out
}

// internetReachable judges an Azure SQL server against both of its firewall
// rule lists.
//
// Reading only firewallRules answered for IPv4 alone, so a server whose only
// wide-open rule was an IPv6 one -- :: through
// ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff, the entire IPv6 internet --
// reported false while it was reachable by anyone.
//
// When the IPv6 list cannot be read (see ipv6FirewallRules) and IPv4 alone does
// not already prove the server open, the answer is not known: this reports null
// rather than false, since false would be the same false negative in a
// different disguise.
func (a *mqlAzureSubscriptionSqlServiceServer) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	rules := a.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	ipv6Rules := a.GetIpv6FirewallRules()
	if ipv6Rules.Error != nil {
		return false, ipv6Rules.Error
	}

	ranges := sqlFirewallRanges(rules.Data)
	ranges = append(ranges, sqlIPv6FirewallRanges(ipv6Rules.Data)...)
	reachable := databaseInternetReachable(pna.Data, ranges)

	if !reachable && ipv6Rules.IsNull() && publicNetworkAccessEnabled(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return reachable, nil
}

// sqlIPv6FirewallRanges collects (startIp, endIp) pairs from a list of MQL SQL
// IPv6 firewall-rule resources, ignoring rules whose accessor lookups error.
func sqlIPv6FirewallRanges(rules []any) [][2]string {
	out := make([][2]string, 0, len(rules))
	for _, r := range rules {
		fr, ok := r.(*mqlAzureSubscriptionSqlServiceServerIpv6FirewallRule)
		if !ok {
			continue
		}
		out = append(out, [2]string{fr.GetStartIpAddress().Data, fr.GetEndIpAddress().Data})
	}
	return out
}

func (a *mqlAzureSubscriptionPostgreSqlServiceFlexibleServer) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	rules := a.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	return databaseInternetReachable(pna.Data, sqlFirewallRanges(rules.Data)), nil
}

func (a *mqlAzureSubscriptionPostgreSqlServiceServer) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	rules := a.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	return databaseInternetReachable(pna.Data, sqlFirewallRanges(rules.Data)), nil
}

func (a *mqlAzureSubscriptionMySqlServiceServer) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	rules := a.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	return databaseInternetReachable(pna.Data, sqlFirewallRanges(rules.Data)), nil
}

func (a *mqlAzureSubscriptionMySqlServiceFlexibleServer) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	rules := a.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	return databaseInternetReachable(pna.Data, sqlFirewallRanges(rules.Data)), nil
}

func (a *mqlAzureSubscriptionAksServiceCluster) internetReachable() (bool, error) {
	priv := a.GetEnablePrivateCluster()
	if priv.Error != nil {
		return false, priv.Error
	}
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	rangesVal := a.GetApiServerAuthorizedIPRanges()
	if rangesVal.Error != nil {
		return false, rangesVal.Error
	}
	ranges := []string{}
	for _, r := range rangesVal.Data {
		if s, ok := r.(string); ok {
			ranges = append(ranges, s)
		}
	}
	return aksApiServerInternetReachable(priv.Data, pna.Data, ranges), nil
}

// storageAccountIsPublic combines the three gates that must all be open for a
// storage account to allow anonymous public reads: public network access not
// disabled, the network rule set defaulting to Allow, and blob containers
// permitted to be made anonymously public.
func storageAccountIsPublic(publicNetworkAccess, networkRuleDefaultAction string, allowBlobPublicAccess bool) bool {
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(networkRuleDefaultAction), "Allow") {
		return false
	}
	return allowBlobPublicAccess
}

func (a *mqlAzureSubscriptionStorageServiceAccount) allowsAnonymousBlobAccess() (bool, error) {
	return a.anonymousBlobAccess(&a.AllowsAnonymousBlobAccess)
}

// isPublic is the deprecated name of allowsAnonymousBlobAccess.
func (a *mqlAzureSubscriptionStorageServiceAccount) isPublic() (bool, error) {
	return a.anonymousBlobAccess(&a.IsPublic)
}

// anonymousBlobAccess answers allowsAnonymousBlobAccess and isPublic. field is
// the one being computed, marked null when a network security perimeter
// decides access.
func (a *mqlAzureSubscriptionStorageServiceAccount) anonymousBlobAccess(field *plugin.TValue[bool]) (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	defaultAction := a.GetNetworkRuleDefaultAction()
	if defaultAction.Error != nil {
		return false, defaultAction.Error
	}
	allowBlobPublic := a.GetAllowBlobPublicAccess()
	if allowBlobPublic.Error != nil {
		return false, allowBlobPublic.Error
	}
	return storageAccountIsPublic(pna.Data, defaultAction.Data, allowBlobPublic.Data), nil
}

// nicIngress is the inbound verdict of one NIC's effective network security
// groups.
type nicIngress struct {
	// noNsg is set when no network security group applies to the NIC.
	noNsg bool
	// known is false when the verdict depends on rules this evaluation does
	// not read.
	known  bool
	admits bool
	// rules are the Allow rules through which the NIC admits the internet.
	rules []map[string]any
}

// nicIngressVerdict judges a NIC's effective groups. Inbound traffic must be
// admitted by every network security group in the chain, so the NIC admits the
// internet only when each group does.
//
// An entry of Virtual Network Manager security admin rules is not a network
// security group and is not required to allow anything: an admin Allow only
// hands the traffic on to the groups, an admin Deny drops it, and an
// AlwaysAllow admits it whatever the groups say. An admin entry with no inbound
// rule, such as the DefaultIPv6OutboundDeny Azure applies, leaves inbound
// traffic to the groups and is skipped. One with inbound rules makes the
// verdict unknown, since those rules are not evaluated here.
func nicIngressVerdict(groups []effectiveNsgGroup) nicIngress {
	var nsgs []effectiveNsgGroup
	for _, g := range groups {
		if !g.adminRules {
			nsgs = append(nsgs, g)
			continue
		}
		if hasInboundRule(g.rules) {
			return nicIngress{}
		}
	}
	if len(nsgs) == 0 {
		return nicIngress{noNsg: true, known: true}
	}
	var rules []map[string]any
	for _, g := range nsgs {
		allows, surviving := nsgAllowsInternetIngress(g.rules)
		if !allows {
			return nicIngress{known: true}
		}
		rules = append(rules, surviving...)
	}
	return nicIngress{known: true, admits: true, rules: rules}
}

// hasInboundRule reports whether any of the rules applies to inbound traffic.
func hasInboundRule(rules []map[string]any) bool {
	for _, r := range rules {
		dir, _ := r["direction"].(string)
		if strings.EqualFold(strings.TrimSpace(dir), "Inbound") {
			return true
		}
	}
	return false
}

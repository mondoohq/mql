// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"go.mondoo.com/mql/utils/netx"
	"google.golang.org/api/compute/v1"
)

// This file decides whether the firewall stack in front of a Compute Engine
// network interface admits the internet. The model follows the documented
// evaluation process (https://cloud.google.com/firewall/docs/firewall-policies-rule-eval-order):
//
//  1. Hierarchical firewall policies, from the organization down to the folder
//     nearest the project.
//  2. System firewall policies.
//  3. VPC firewall rules and network firewall policies (global, then regional),
//     in the order the network's networkFirewallPolicyEnforcementOrder sets:
//     AFTER_CLASSIC_FIREWALL (the default) puts the VPC rules first,
//     BEFORE_CLASSIC_FIREWALL puts them last.
//  4. The implied deny for ingress.
//
// Within one policy (and within the VPC rules) the matching rule with the
// highest priority, the lowest number, decides a packet. allow and deny end the
// evaluation, goto_next hands the packet to the next policy, and a policy with
// no matching rule does the same.
//
// The evaluation runs once per class of traffic (protocol and port) that the
// rules tell apart, and tracks the source addresses each rule decides. A packet
// class admits the internet when the sources that end up allowed do, as netx
// judges them. That is the per-port union: two allow rules on the same port,
// each holding half of the internet, together admit it.

// fwAction is what a matching rule does with a packet.
type fwAction int

const (
	fwAllow fwAction = iota
	fwDeny
	fwGotoNext
)

// policyRuleAction reads a firewall policy rule's action. Traffic a rule sends
// to apply_security_profile_group is allowed after layer 7 inspection, so it
// reaches the instance and counts as allowed. An action this code does not know
// returns false, with fwAllow.
func policyRuleAction(action string) (fwAction, bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "allow", "apply_security_profile_group":
		return fwAllow, true
	case "deny":
		return fwDeny, true
	case "goto_next":
		return fwGotoNext, true
	}
	return fwAllow, false
}

// fwLayer4 is one protocol of a rule's layer 4 match. No port ranges means
// every port of the protocol.
type fwLayer4 struct {
	protocol string
	ports    []firewallPortRange
}

// fwEvalRule is a firewall rule reduced to what the evaluation needs.
type fwEvalRule struct {
	priority int64
	action   fwAction
	// sources are the source ranges as the API returns them.
	sources []string
	// unresolvedSources marks an allow or goto_next rule that also names
	// sources this code cannot turn into addresses (address groups, FQDNs,
	// geolocations, threat intelligence lists). They may be any address.
	unresolvedSources bool
	// layer4 is the protocol and port match. Empty matches every packet.
	layer4 []fwLayer4
	// uncertain marks a rule whose targeting could not be decided for this
	// instance (secure tags, destination ranges, or a tier that could not be
	// read).
	uncertain bool
	// ref identifies the rule to the caller; -1 for none.
	ref int
}

// fwEvalPolicy is one step of the evaluation: a policy, or the VPC rules.
type fwEvalPolicy struct {
	rules []fwEvalRule
}

// unknownFirewallPolicy stands in for a policy or a set of rules that could not
// be read. Read optimistically it allows everything, read pessimistically it
// denies everything, so it only changes the verdict where its contents would.
func unknownFirewallPolicy() fwEvalPolicy {
	all := []string{"0.0.0.0/0", "::/0"}
	return fwEvalPolicy{rules: []fwEvalRule{
		{action: fwAllow, sources: all, uncertain: true, ref: -1},
		{action: fwDeny, sources: all, uncertain: true, ref: -1},
	}}
}

// layer4FromEntries reads a rule's layer 4 entries, one per entry as the API
// lists them. An entry with no ports covers every port of its protocol, even
// when another entry names the same protocol with ports: matches() ORs the
// entries, so tcp:[22] beside tcp:[] is every TCP port.
//
// What cannot be read is handled by action. A deny is read strictly: an
// unreadable port is dropped, an entry left with no port is dropped, and ok is
// false when nothing is left, so the deny matches nothing. An allow or goto_next
// widens an unreadable port to every port of its protocol and an empty entry
// list to every packet; for a goto_next that changes where traffic goes, so
// unreadable is true and the caller marks the rule uncertain.
func layer4FromEntries(entries []protocolPort, action fwAction) (layer4 []fwLayer4, ok bool, unreadable bool) {
	strict := action == fwDeny
	if len(entries) == 0 {
		// Compute always returns a layer 4 match; an empty one was not read.
		return nil, !strict, !strict
	}
	res := []fwLayer4{}
	for _, e := range entries {
		if strings.TrimSpace(e.protocol) == "" {
			unreadable = true
			if !strict {
				res = append(res, fwLayer4{protocol: firewallProtocolAll})
			}
			continue
		}
		if len(e.ports) == 0 {
			res = append(res, fwLayer4{protocol: e.protocol})
			continue
		}
		entry := fwLayer4{protocol: e.protocol}
		entryUnreadable := false
		for _, spec := range e.ports {
			span, ok := parseFirewallPortSpec(spec)
			if !ok {
				entryUnreadable = true
				continue
			}
			entry.ports = append(entry.ports, span)
		}
		switch {
		case entryUnreadable && !strict:
			unreadable = true
			res = append(res, fwLayer4{protocol: e.protocol})
		case len(entry.ports) > 0:
			res = append(res, entry)
		}
	}
	if len(res) == 0 {
		return nil, false, unreadable
	}
	return res, true, unreadable
}

// fwPoint is one class of traffic: a protocol and a port.
type fwPoint struct {
	protocol string
	port     int64
}

// fwOtherProtocol stands for every protocol no rule names; only rules on all
// protocols match it.
const fwOtherProtocol = "other protocols"

func (r fwEvalRule) matches(p fwPoint) bool {
	if len(r.layer4) == 0 {
		return true
	}
	for _, l4 := range r.layer4 {
		if !firewallProtocolCovers(l4.protocol, p.protocol) {
			continue
		}
		if len(l4.ports) == 0 {
			return true
		}
		for _, span := range l4.ports {
			if p.port >= span.from && p.port <= span.to {
				return true
			}
		}
	}
	return false
}

// trafficPoints returns one point per class of traffic the rules tell apart.
// For each protocol a rule names, the ports where some rule's port range
// starts or ends split 0-65535 into spans no rule distinguishes inside; one
// port per span stands for it. Every other protocol is one more point.
func trafficPoints(chain []fwEvalPolicy) []fwPoint {
	protocols := []string{}
	for _, pol := range chain {
		for _, r := range pol.rules {
			for _, l4 := range r.layer4 {
				p := normalizeFirewallProtocol(l4.protocol)
				if p != firewallProtocolAll && !slices.Contains(protocols, p) {
					protocols = append(protocols, p)
				}
			}
		}
	}
	slices.Sort(protocols)

	points := []fwPoint{}
	for _, proto := range protocols {
		ports := []int64{0}
		for _, pol := range chain {
			for _, r := range pol.rules {
				for _, l4 := range r.layer4 {
					if !firewallProtocolCovers(l4.protocol, proto) {
						continue
					}
					for _, span := range l4.ports {
						ports = append(ports, span.from)
						if span.to < 65535 {
							ports = append(ports, span.to+1)
						}
					}
				}
			}
		}
		slices.Sort(ports)
		for _, port := range slices.Compact(ports) {
			points = append(points, fwPoint{protocol: proto, port: port})
		}
	}
	return append(points, fwPoint{protocol: fwOtherProtocol})
}

// allowSourceSet reads an allow or goto_next rule's sources. CIDRs and single
// addresses count, read the way netx reads them; anything else is skipped.
func allowSourceSet(sources []string) netx.AddressSet {
	set, _ := netx.ParseAddressSet(sources, netx.ParseOptions{})
	return set
}

// denySourceSet reads a deny rule's sources strictly: a prefix with host bits
// set, an IPv4-mapped IPv6 prefix, or anything else that is not plainly one
// address family's prefix or address is dropped rather than read wider than
// written. Reading a deny wide errs toward reporting the instance closed.
func denySourceSet(sources []string) netx.AddressSet {
	entries := []string{}
	for _, s := range sources {
		s = strings.TrimSpace(s)
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil && p == p.Masked() && !p.Addr().Is4In6() && p.Addr().Zone() == "" {
				entries = append(entries, p.String())
			}
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && !a.Is4In6() {
			entries = append(entries, a.String())
		}
	}
	set, _ := netx.ParseAddressSet(entries, netx.ParseOptions{})
	return set
}

var allAddresses = allowSourceSet([]string{"0.0.0.0/0", "::/0"})

// fwReading picks how uncertain rules are read. The optimistic reading keeps
// uncertain allow rules and drops uncertain deny and goto_next rules; the
// pessimistic one does the opposite. When both agree, the uncertainty does not
// change the verdict.
type fwReading bool

const (
	fwOptimistic  fwReading = false
	fwPessimistic fwReading = true
)

// sortedRules returns a policy's rules in evaluation order: lowest priority
// number first, and a deny ahead of an allow of the same priority, which is how
// VPC firewall rules break a tie. Policy rules have unique priorities.
func (p fwEvalPolicy) sortedRules() []fwEvalRule {
	rules := slices.Clone(p.rules)
	slices.SortStableFunc(rules, func(a, b fwEvalRule) int {
		if a.priority != b.priority {
			if a.priority < b.priority {
				return -1
			}
			return 1
		}
		if (a.action == fwDeny) != (b.action == fwDeny) {
			if a.action == fwDeny {
				return -1
			}
			return 1
		}
		return 0
	})
	return rules
}

// evalPoint runs one class of traffic through the chain and returns the
// sources that end up allowed, and the refs of the allow rules that allowed
// some of them.
func evalPoint(chain [][]fwEvalRule, point fwPoint, reading fwReading) (netx.AddressSet, []int) {
	remaining := allAddresses
	var allowed netx.AddressSet
	var refs []int
	for _, rules := range chain {
		undecided := remaining
		var carried netx.AddressSet
		for _, r := range rules {
			if undecided.IsEmpty() {
				break
			}
			if !r.matches(point) {
				continue
			}
			if r.uncertain && (reading == fwPessimistic) == (r.action == fwAllow) {
				continue
			}
			var src netx.AddressSet
			switch {
			case r.action == fwDeny:
				src = denySourceSet(r.sources)
			case r.unresolvedSources && reading == fwOptimistic:
				src = allAddresses
			default:
				src = allowSourceSet(r.sources)
			}
			taken := undecided.Intersect(src)
			if taken.IsEmpty() {
				continue
			}
			undecided = undecided.Subtract(taken)
			switch r.action {
			case fwAllow:
				allowed = allowed.Union(taken)
				if r.ref >= 0 && !slices.Contains(refs, r.ref) {
					refs = append(refs, r.ref)
				}
			case fwGotoNext:
				carried = carried.Union(taken)
			}
		}
		remaining = undecided.Union(carried)
	}
	// What is left meets the implied deny.
	return allowed, refs
}

// fwVerdict is what one evaluation of a chain found.
type fwVerdict struct {
	// v4 and v6 report whether some class of traffic admits the internet in
	// that address family.
	v4, v6 bool
	// refs are the allow rules that admit internet traffic in a class that is
	// open, in ascending order.
	refs []int
}

// evalChain evaluates every class of traffic through the chain.
func evalChain(chain []fwEvalPolicy, reading fwReading) fwVerdict {
	sorted := make([][]fwEvalRule, 0, len(chain))
	for _, p := range chain {
		sorted = append(sorted, p.sortedRules())
	}
	var v fwVerdict
	for _, point := range trafficPoints(chain) {
		allowed, refs := evalPoint(sorted, point, reading)
		v4, v6 := allowed.AdmitsInternetIPv4(), allowed.AdmitsInternetIPv6()
		if !v4 && !v6 {
			continue
		}
		v.v4 = v.v4 || v4
		v.v6 = v.v6 || v6
		for _, r := range refs {
			if !slices.Contains(v.refs, r) {
				v.refs = append(v.refs, r)
			}
		}
	}
	slices.Sort(v.refs)
	return v
}

// fwOutcome is a three-valued answer: known reports whether all readings of
// the firewall stack agreed.
type fwOutcome struct {
	known bool
	value bool
}

// nicFirewallResult is the firewall verdict for one network interface.
type nicFirewallResult struct {
	// allowsIngress: some class of traffic admits the internet in some family.
	allowsIngress fwOutcome
	// reachable: some class admits the internet in a family the interface has
	// an external address in.
	reachable fwOutcome
	// refs are the allow rules that admit internet traffic, read from the
	// first chain optimistically.
	refs []int
}

// fwChainParts are the steps of a network interface's firewall stack, before
// they are put in order.
type fwChainParts struct {
	// hierarchy holds the hierarchical policies. Their order (organization
	// first, then folders down to the project) is not part of the
	// getEffectiveFirewalls response, so every order is tried.
	hierarchy []fwEvalPolicy
	// system holds the system firewall policies, in evaluation order.
	system []fwEvalPolicy
	// vpc holds the VPC firewall rules.
	vpc fwEvalPolicy
	// network holds the global, then the regional, network firewall policies.
	network []fwEvalPolicy
	// enforcementOrder is the network's networkFirewallPolicyEnforcementOrder;
	// "" when it could not be read, in which case both orders are tried.
	enforcementOrder string
}

// maxHierarchyPermutations bounds how many hierarchical policies are put in
// every order. A policy on more than five levels above a project is rare; past
// that the order cannot be settled, so the verdict is unknown
// (evaluateNicFirewalls) and only the given order is evaluated, for the rules
// it reports.
const maxHierarchyPermutations = 5

// chains returns every order of the stack the evaluation has to consider.
func (c fwChainParts) chains() [][]fwEvalPolicy {
	var tails [][]fwEvalPolicy
	switch strings.ToUpper(c.enforcementOrder) {
	case "BEFORE_CLASSIC_FIREWALL":
		tails = [][]fwEvalPolicy{append(slices.Clone(c.network), c.vpc)}
	case "AFTER_CLASSIC_FIREWALL":
		tails = [][]fwEvalPolicy{append([]fwEvalPolicy{c.vpc}, c.network...)}
	default:
		tails = [][]fwEvalPolicy{
			append([]fwEvalPolicy{c.vpc}, c.network...),
			append(slices.Clone(c.network), c.vpc),
		}
	}

	var heads [][]fwEvalPolicy
	if len(c.hierarchy) <= maxHierarchyPermutations {
		heads = permutations(c.hierarchy)
	} else {
		heads = [][]fwEvalPolicy{slices.Clone(c.hierarchy)}
	}

	res := [][]fwEvalPolicy{}
	for _, head := range heads {
		for _, tail := range tails {
			chain := slices.Clone(head)
			chain = append(chain, c.system...)
			chain = append(chain, tail...)
			res = append(res, chain)
		}
	}
	return res
}

// permutations returns every order of policies, starting with the given one.
func permutations(policies []fwEvalPolicy) [][]fwEvalPolicy {
	if len(policies) <= 1 {
		return [][]fwEvalPolicy{slices.Clone(policies)}
	}
	res := [][]fwEvalPolicy{}
	for i := range policies {
		rest := make([]fwEvalPolicy, 0, len(policies)-1)
		rest = append(rest, policies[:i]...)
		rest = append(rest, policies[i+1:]...)
		for _, tail := range permutations(rest) {
			res = append(res, append([]fwEvalPolicy{policies[i]}, tail...))
		}
	}
	return res
}

// evaluateNicFirewalls evaluates every order and reading of the stack. A
// verdict all of them agree on is known; otherwise it is unknown. hasV4 and
// hasV6 report which families the interface has an external address in.
func evaluateNicFirewalls(parts fwChainParts, hasV4, hasV6 bool) nicFirewallResult {
	var res nicFirewallResult
	first := true
	for _, chain := range parts.chains() {
		for _, reading := range []fwReading{fwOptimistic, fwPessimistic} {
			v := evalChain(chain, reading)
			allows := v.v4 || v.v6
			reach := (hasV4 && v.v4) || (hasV6 && v.v6)
			if first {
				res.allowsIngress = fwOutcome{known: true, value: allows}
				res.reachable = fwOutcome{known: true, value: reach}
				res.refs = v.refs
				first = false
				continue
			}
			if res.allowsIngress.value != allows {
				res.allowsIngress.known = false
			}
			if res.reachable.value != reach {
				res.reachable.known = false
			}
		}
	}
	if len(parts.hierarchy) > maxHierarchyPermutations {
		// Not every order was tried, so no verdict is settled.
		res.allowsIngress.known = false
		res.reachable.known = false
	}
	return res
}

// fallbackOutcome adjusts a verdict reached without getEffectiveFirewalls.
// That evaluation cannot read hierarchical or system firewall policies, and
// one of them could allow traffic the network's own rules deny, so a negative
// answer is unknown. A positive one stands: it errs toward reporting the
// instance exposed.
func fallbackOutcome(o fwOutcome) fwOutcome {
	if o.known && o.value {
		return o
	}
	return fwOutcome{}
}

// combineOutcomes is the any-of over network interfaces: true when one is
// known true, unknown when none is but one is unknown, false otherwise.
func combineOutcomes(outcomes []fwOutcome) fwOutcome {
	res := fwOutcome{known: true}
	for _, o := range outcomes {
		if o.known && o.value {
			return fwOutcome{known: true, value: true}
		}
		if !o.known {
			res.known = false
		}
	}
	return res
}

// fwTarget is what a rule's targeting is matched against: the network
// interface's network, as a computeRefKey, and the instance's network tags and
// service accounts.
type fwTarget struct {
	networkKey      string
	tags            map[string]bool
	serviceAccounts map[string]bool
}

// vpcFirewallInput is a VPC firewall rule as the evaluation reads it, from the
// API struct or from the MQL resource.
type vpcFirewallInput struct {
	network               string
	direction             string
	disabled              bool
	priority              int64
	allow                 bool
	layer4                []protocolPort
	sources               []string
	destinationRanges     []string
	targetTags            []any
	targetServiceAccounts []any
}

// vpcFirewallInputFromAPI reads a VPC firewall rule from the API struct. A
// rule carries either allow entries or deny entries, never both.
func vpcFirewallInputFromAPI(fw *compute.Firewall) vpcFirewallInput {
	in := vpcFirewallInput{
		network:               fw.Network,
		direction:             fw.Direction,
		disabled:              fw.Disabled,
		priority:              fw.Priority,
		allow:                 len(fw.Allowed) > 0,
		sources:               fw.SourceRanges,
		destinationRanges:     fw.DestinationRanges,
		targetTags:            stringsToAny(fw.TargetTags),
		targetServiceAccounts: stringsToAny(fw.TargetServiceAccounts),
	}
	if in.allow {
		for _, e := range fw.Allowed {
			if e != nil {
				in.layer4 = append(in.layer4, protocolPort{protocol: e.IPProtocol, ports: e.Ports})
			}
		}
	} else {
		for _, e := range fw.Denied {
			if e != nil {
				in.layer4 = append(in.layer4, protocolPort{protocol: e.IPProtocol, ports: e.Ports})
			}
		}
	}
	return in
}

func stringsToAny(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// isIngress reads a rule direction. Compute defaults an absent direction to
// INGRESS.
func isIngress(direction string) bool {
	return direction == "" || strings.EqualFold(direction, "INGRESS")
}

// vpcFirewallEvalRule turns a VPC firewall rule into an evaluation rule. ok
// is false for a rule that does not take part: disabled, egress, on another
// network (compared by project and name, so a same-named network in another
// project never matches), or targeting other instances.
func vpcFirewallEvalRule(in vpcFirewallInput, t fwTarget, ref int) (fwEvalRule, bool) {
	if in.disabled || !isIngress(in.direction) {
		return fwEvalRule{}, false
	}
	if computeRefKey(in.network) != t.networkKey {
		return fwEvalRule{}, false
	}
	if !firewallTargetsInstance(in.targetTags, in.targetServiceAccounts, t.tags, t.serviceAccounts) {
		return fwEvalRule{}, false
	}
	action := fwDeny
	if in.allow {
		action = fwAllow
	}
	// An allow widens what it cannot read; that errs toward exposure.
	layer4, ok, _ := layer4FromEntries(in.layer4, action)
	if !ok {
		return fwEvalRule{}, false
	}
	return fwEvalRule{
		priority: in.priority,
		action:   action,
		sources:  in.sources,
		layer4:   layer4,
		// A destination range applies the rule to only some of the
		// instance's addresses.
		uncertain: len(in.destinationRanges) > 0,
		ref:       ref,
	}, true
}

// policyEvalRule turns a firewall policy rule (hierarchical, network or
// system) into an evaluation rule. ok is false for a rule that does not take
// part.
//
// checkTargets decides whether the rule's target service accounts and secure
// tags are matched here. getEffectiveFirewalls already returns only the rules
// that target the instance when either is set, so it passes false. Without it
// the instance's service accounts are known but its secure tags are not, so a
// rule with targetSecureTags is uncertain.
func policyEvalRule(r *compute.FirewallPolicyRule, t fwTarget, checkTargets bool, ref int) (fwEvalRule, bool) {
	if r == nil || r.Disabled || !isIngress(r.Direction) {
		return fwEvalRule{}, false
	}
	action, known := policyRuleAction(r.Action)
	// targetResources names the networks the rule lands on; empty is all.
	if len(r.TargetResources) > 0 && !slices.ContainsFunc(r.TargetResources, func(n string) bool {
		return computeRefKey(n) == t.networkKey
	}) {
		return fwEvalRule{}, false
	}
	// An action this code does not know may allow the traffic or not; it is
	// read as an uncertain allow.
	uncertain := !known
	if checkTargets {
		// targetServiceAccounts and targetSecureTags pick instances within
		// the network; empty is all.
		if len(r.TargetServiceAccounts) > 0 && !slices.ContainsFunc(r.TargetServiceAccounts, func(sa string) bool {
			return t.serviceAccounts[sa]
		}) {
			return fwEvalRule{}, false
		}
		if len(r.TargetSecureTags) > 0 {
			uncertain = true
		}
	}

	res := fwEvalRule{priority: r.Priority, action: action, ref: ref}
	m := r.Match
	if m == nil {
		m = &compute.FirewallPolicyRuleMatcher{}
	}
	res.sources = m.SrcIpRanges

	switch strings.ToUpper(firstNonEmpty(m.SrcNetworkContext, m.SrcNetworkType)) {
	case "", "UNSPECIFIED":
	case "INTERNET":
		// Internet sources only. With no other source it is all of them.
		if len(m.SrcIpRanges) == 0 && len(m.SrcAddressGroups) == 0 && len(m.SrcFqdns) == 0 &&
			len(m.SrcRegionCodes) == 0 && len(m.SrcThreatIntelligences) == 0 {
			res.sources = []string{"0.0.0.0/0", "::/0"}
		}
	default:
		// NON_INTERNET, INTRA_VPC, VPC_NETWORKS: no internet source matches.
		return fwEvalRule{}, false
	}
	// Address groups, FQDNs, geolocations and threat intelligence lists name
	// sources this code cannot resolve. On an allow or goto_next rule they may
	// be any address, which the optimistic reading takes and the pessimistic one
	// leaves out, so the verdict is unknown where they decide it. On a deny they
	// are left out, which errs toward reporting the instance reachable.
	if action != fwDeny && (len(m.SrcAddressGroups) > 0 || len(m.SrcFqdns) > 0 ||
		len(m.SrcRegionCodes) > 0 || len(m.SrcThreatIntelligences) > 0) {
		res.unresolvedSources = true
	}
	if len(m.DestIpRanges) > 0 || len(m.DestAddressGroups) > 0 || len(m.DestFqdns) > 0 ||
		len(m.DestRegionCodes) > 0 || len(m.DestThreatIntelligences) > 0 {
		uncertain = true
	}
	res.uncertain = uncertain

	entries := make([]protocolPort, 0, len(m.Layer4Configs))
	for _, e := range m.Layer4Configs {
		if e != nil {
			entries = append(entries, protocolPort{protocol: e.IpProtocol, ports: e.Ports})
		}
	}
	layer4, ok, unreadable := layer4FromEntries(entries, action)
	if !ok {
		return fwEvalRule{}, false
	}
	if unreadable && action == fwGotoNext {
		res.uncertain = true
	}
	res.layer4 = layer4
	return res, true
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// fwRuleOrigin records where an evaluation rule came from, so the rules that
// open an instance can be reported as MQL resources.
type fwRuleOrigin struct {
	// firewall is a VPC firewall rule from getEffectiveFirewalls.
	firewall *compute.Firewall
	// policyRule is a firewall policy rule from getEffectiveFirewalls, and
	// policyRuleIdPrefix qualifies its MQL id.
	policyRule         *compute.FirewallPolicyRule
	policyRuleIdPrefix string
	// resource is the MQL resource the rule was read from.
	resource any
}

// effectivePolicyRuleIdPrefix qualifies the MQL ids of the rules of a policy
// read from getEffectiveFirewalls. Hierarchical policies keep the prefix their
// rules have when listed from the organization or folder. A network policy is
// named within its network's project (and region), which the response does not
// return, so the network and region qualify it.
func effectivePolicyRuleIdPrefix(p *compute.InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy, networkKey, region string) string {
	switch strings.ToUpper(p.Type) {
	case "HIERARCHY":
		return p.Name
	case "NETWORK":
		return networkKey + "/firewallPolicies/" + p.Name
	case "NETWORK_REGIONAL":
		return networkKey + "/regions/" + region + "/firewallPolicies/" + p.Name
	}
	return strings.ToLower(p.Type) + "/" + p.Name
}

// rankedPolicy is a policy with its place among its peers.
type rankedPolicy struct {
	policy   fwEvalPolicy
	priority int64
	regional bool
}

// sortRankedPolicies orders policies global before regional, then by
// association priority, and returns them.
func sortRankedPolicies(in []rankedPolicy) []fwEvalPolicy {
	slices.SortStableFunc(in, func(a, b rankedPolicy) int {
		if a.regional != b.regional {
			if a.regional {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.priority, b.priority)
	})
	out := make([]fwEvalPolicy, 0, len(in))
	for _, p := range in {
		out = append(out, p.policy)
	}
	return out
}

// effectiveChainParts builds the firewall stack of a network interface from
// its getEffectiveFirewalls response. The enforcement order is not part of
// the response; the caller reads it from the network.
func effectiveChainParts(resp *compute.InstancesGetEffectiveFirewallsResponse, t fwTarget, region string) (fwChainParts, []fwRuleOrigin) {
	var parts fwChainParts
	var origins []fwRuleOrigin

	for _, fw := range resp.Firewalls {
		if fw == nil {
			continue
		}
		r, ok := vpcFirewallEvalRule(vpcFirewallInputFromAPI(fw), t, len(origins))
		if !ok {
			continue
		}
		origins = append(origins, fwRuleOrigin{firewall: fw})
		parts.vpc.rules = append(parts.vpc.rules, r)
	}

	var system, network []rankedPolicy
	for _, p := range resp.FirewallPolicys {
		if p == nil {
			continue
		}
		prefix := effectivePolicyRuleIdPrefix(p, t.networkKey, region)
		var pol fwEvalPolicy
		for _, rule := range p.Rules {
			r, ok := policyEvalRule(rule, t, false, len(origins))
			if !ok {
				continue
			}
			origins = append(origins, fwRuleOrigin{policyRule: rule, policyRuleIdPrefix: prefix})
			pol.rules = append(pol.rules, r)
		}
		typ := strings.ToUpper(p.Type)
		switch typ {
		case "HIERARCHY":
			parts.hierarchy = append(parts.hierarchy, pol)
		case "SYSTEM_GLOBAL", "SYSTEM_REGIONAL":
			system = append(system, rankedPolicy{pol, p.Priority, typ == "SYSTEM_REGIONAL"})
		case "NETWORK", "NETWORK_REGIONAL":
			network = append(network, rankedPolicy{pol, p.Priority, typ == "NETWORK_REGIONAL"})
		default:
			// A type this code does not know has no known place in the
			// order, so it is tried in every position a hierarchical policy
			// is.
			parts.hierarchy = append(parts.hierarchy, pol)
		}
	}
	parts.system = sortRankedPolicies(system)
	parts.network = sortRankedPolicies(network)
	return parts, origins
}

// policyAssociation reports whether a network firewall policy is associated
// with the network (compared by project and name) and at which association
// priority. Each association is a dict whose attachmentTarget names the
// network.
func policyAssociation(associations []any, networkKey string) (bool, int64) {
	for _, a := range associations {
		assoc, ok := a.(map[string]any)
		if !ok {
			continue
		}
		target, ok := assoc["attachmentTarget"].(string)
		if !ok || target == "" || computeRefKey(target) != networkKey {
			continue
		}
		var priority int64
		switch p := assoc["priority"].(type) {
		case float64:
			priority = int64(p)
		case int64:
			priority = p
		}
		return true, priority
	}
	return false, 0
}

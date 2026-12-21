// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/netip"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/oci/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

// ociUniqueLocalV6 is the fc00::/7 unique-local range, the IPv6 equivalent of
// RFC1918 space. netip's IsGlobalUnicast reports true for it, so it has to be
// excluded separately.
var ociUniqueLocalV6 = netip.MustParsePrefix("fc00::/7")

// ociAnyPublicIpv6 reports whether any of the given addresses is a globally
// routable IPv6 address, meaning the VNIC is reachable over IPv6.
func ociAnyPublicIpv6(addresses []any) bool {
	for _, raw := range addresses {
		s, ok := raw.(string)
		if !ok {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !addr.Is6() {
			continue
		}
		if addr.IsGlobalUnicast() && !ociUniqueLocalV6.Contains(addr) {
			return true
		}
	}
	return false
}

// ociNsgRuleOpensIngress reports whether an OCI network-security-group rule dict
// is an INGRESS rule admitting traffic to a service port from the internet. The
// dict is the deprecated shape of the same rule the security rule resource
// carries, so it is decided by the same predicate to keep the two descriptions
// of an opening from drifting apart.
func ociNsgRuleOpensIngress(rule map[string]any) bool {
	direction, _ := rule["direction"].(string)
	sourceType, _ := rule["sourceType"].(string)
	source, _ := rule["source"].(string)
	protocol, _ := rule["protocol"].(string)
	return ociRuleValuesOpenIngress(ociIngressRuleValues{
		direction:  direction,
		sourceType: sourceType,
		source:     source,
		protocol:   protocol,
	})
}

// ociIngressRuleValues is the set of rule values the open-ingress predicate
// decides on. Both rule sources normalize onto securityRule before they reach
// MQL, so the same values arrive whichever layer wrote the rule. They are named
// rather than passed positionally because four strings in a row are four
// chances to swap two of them without the compiler noticing.
type ociIngressRuleValues struct {
	// direction is INGRESS or EGRESS. A security list ingress rule states none
	// of its own, so its adapter supplies INGRESS.
	direction string
	// sourceType is CIDR_BLOCK, SERVICE_CIDR_BLOCK or NETWORK_SECURITY_GROUP,
	// or empty when the rule does not state one.
	sourceType string
	// source is the CIDR block, service label or group OCID the rule admits.
	source string
	// protocol is the IANA protocol number as a string, or "all".
	protocol string
}

// OCI states a security rule's transport protocol as the IANA protocol number
// in a string ("6" for TCP, "17" for UDP), or "all" for every protocol. Only the
// two protocols carrying no ports are named: they are the only values the
// open-ingress predicate has to tell apart from every other.
const (
	ociProtocolICMP   = "1"
	ociProtocolICMPv6 = "58"
)

// ociProtocolOpensServicePort reports whether a rule's protocol admits traffic
// to a service port, which is what makes an ingress opening something a host
// can actually be reached on.
//
// OCI states the protocol as the IANA protocol number in a string ("6" for TCP,
// "17" for UDP, "1" for ICMP, "58" for ICMPv6), or "all" for every protocol.
// ICMP and ICMPv6 carry no ports. That matters because the default VCN security
// list ships two 0.0.0.0/0 ingress rules, TCP 22 and ICMP type 3 code 4 for Path
// MTU Discovery, and Oracle documents keeping the ICMP one even on hardened
// subnets. Counting ICMP as an opening left a subnet with SSH removed reading
// exactly like a subnet with SSH open to the world, so the field could not be
// used to find hosts reachable on a service port.
//
// Every other value opens a port, including one that is empty or not a protocol
// number at all: a protocol that could not be read is an unknown, and an unknown
// must fail toward reachable rather than report a resource as protected.
func ociProtocolOpensServicePort(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case ociProtocolICMP, ociProtocolICMPv6:
		return false
	default:
		return true
	}
}

// ociRuleValuesOpenIngress is the predicate itself. A rule is an internet-wide
// opening when it is inbound, its source is a CIDR block that admits the
// internet as netx judges it, and its protocol reaches a service port. NSG and SERVICE_CIDR_BLOCK sources
// reference internal networks rather than an internet-wide opening, so only a
// CIDR_BLOCK (or unset) source can be public.
//
// The destination port range is deliberately not consulted to close a rule. A
// rule that states no range covers every port, which is wider than any explicit
// range and not narrower, and an explicit range still leaves ports reachable.
// Reading an absent range as "no ports" would clear exactly the widest rules.
func ociRuleValuesOpenIngress(rule ociIngressRuleValues) bool {
	if !strings.EqualFold(rule.direction, securityRuleIngress) {
		return false
	}
	if rule.sourceType != "" && !strings.EqualFold(rule.sourceType, "CIDR_BLOCK") {
		return false
	}
	if !netx.CoversInternet(rule.source) {
		return false
	}
	return ociProtocolOpensServicePort(rule.protocol)
}

// ociOpenIngressRules returns the security rule resources of one layer (every
// attached network security group, or every security list of a subnet) that
// open some port to the internet. The rules are judged together per protocol
// and port (ociOpenRulesByPort), so two rules for the halves of a range on the
// same port open it although neither does alone. Only inbound rules with a
// CIDR_BLOCK (or unset) source and a protocol that reaches a service port take
// part, as in ociRuleValuesOpenIngress.
func ociOpenIngressRules(rules []any) ([]any, error) {
	var candidates []*mqlOciNetworkSecurityRule
	var portRules []ociPortRule
	for _, r := range rules {
		rule, ok := r.(*mqlOciNetworkSecurityRule)
		if !ok {
			continue
		}
		direction := rule.GetDirection()
		if direction.Error != nil {
			return nil, direction.Error
		}
		sourceType := rule.GetSourceType()
		if sourceType.Error != nil {
			return nil, sourceType.Error
		}
		protocol := rule.GetProtocol()
		if protocol.Error != nil {
			return nil, protocol.Error
		}
		if !strings.EqualFold(direction.Data, securityRuleIngress) ||
			(sourceType.Data != "" && !strings.EqualFold(sourceType.Data, "CIDR_BLOCK")) ||
			!ociProtocolOpensServicePort(protocol.Data) {
			continue
		}
		source := rule.GetSource()
		if source.Error != nil {
			return nil, source.Error
		}
		dstMin := rule.GetDestinationPortMin()
		if dstMin.Error != nil {
			return nil, dstMin.Error
		}
		dstMax := rule.GetDestinationPortMax()
		if dstMax.Error != nil {
			return nil, dstMax.Error
		}
		pr := ociPortRule{protocol: strings.ToLower(strings.TrimSpace(protocol.Data)), source: source.Data, allPorts: true}
		if pr.protocol == "all" {
			pr.anyProtocol = true
		}
		if !dstMin.IsNull() && !dstMax.IsNull() && dstMin.IsSet() && dstMax.IsSet() {
			pr.allPorts = false
			pr.from, pr.to = dstMin.Data, max(dstMin.Data, dstMax.Data)
		}
		candidates = append(candidates, rule)
		portRules = append(portRules, pr)
	}
	open := []any{}
	for _, i := range ociOpenRulesByPort(portRules) {
		open = append(open, candidates[i])
	}
	return open, nil
}

// ociPortRule is one inbound rule as ociOpenRulesByPort reads it.
type ociPortRule struct {
	// anyProtocol is true for a rule matching every protocol ("all").
	anyProtocol bool
	protocol    string
	// allPorts is true for a rule stating no destination port range.
	allPorts bool
	from, to int64
	source   string
}

// ociOpenRulesByPort returns the indexes of the rules that open some port to
// the internet. For each protocol, the candidate ports are the first port of
// every rule's range; the rules covering any port are the same as or a subset
// of those covering the nearest candidate at or below it. A port is open when
// the sources of every rule covering it, taken together, admit the internet as
// netx judges them, and each of those rules is reported unless its own source
// is only private address space (ociSourceHasPublicAddresses).
func ociOpenRulesByPort(rules []ociPortRule) []int {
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
					sources = append(sources, r.source)
				}
			}
			if len(members) == 0 || !netx.CoversInternet(sources...) {
				continue
			}
			for _, i := range members {
				if ociSourceHasPublicAddresses(rules[i].source) {
					open[i] = true
				}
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

// ociNonPublicSources is address space no internet host sends from: the
// RFC 1918 private ranges, shared address space (RFC 6598), loopback and
// link-local, in both families.
var ociNonPublicSources, _ = netx.ParseAddressSet([]string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
	"127.0.0.0/8", "169.254.0.0/16",
	"fc00::/7", "fe80::/10", "::1/128",
}, netx.ParseOptions{})

// ociSourceHasPublicAddresses reports whether a rule's source holds any
// address outside ociNonPublicSources. A rule whose source is only private
// space admits no internet traffic, even when another rule opens the same port
// to the internet. A source that cannot be read counts as public, so an
// unknown fails toward reachable.
func ociSourceHasPublicAddresses(source string) bool {
	set, unparsed := netx.ParseAddressSet([]string{source}, netx.ParseOptions{})
	if len(unparsed) > 0 {
		return true
	}
	return !set.Subtract(ociNonPublicSources).IsEmpty()
}

// ociCollectOpenNsgRules inspects the INGRESS rules of the given network
// security group resources and returns the ones that open a port to the
// internet, judged together across the groups (ociOpenIngressRules), along with
// whether the NSG set admits ingress at all. With no NSG
// attached the resource falls back to its subnet's default security posture,
// which OCI leaves open, so an empty NSG set counts as admitting ingress (the
// "no firewall == open" convention shared with the other providers).
//
// The verdict is decided on the security rule resources. The matching dicts are
// returned alongside them only to keep the deprecated openIngressRules field
// populated, and are read from the same fetch, so no extra call is made.
func ociCollectOpenNsgRules(nsgs []any) (typedOpen []any, dictOpen []any, allowsIngress bool, err error) {
	ruleSets := make([][]map[string]any, 0, len(nsgs))
	allTyped := []any{}
	nsgCount := 0
	for _, g := range nsgs {
		nsg, ok := g.(*mqlOciNetworkNetworkSecurityGroup)
		if !ok {
			continue
		}
		nsgCount++

		typedRules := nsg.GetIngressRules()
		if typedRules.Error != nil {
			return nil, nil, false, typedRules.Error
		}
		allTyped = append(allTyped, typedRules.Data...)

		rules := nsg.GetIngressSecurityRules()
		if rules.Error != nil {
			return nil, nil, false, rules.Error
		}
		set := make([]map[string]any, 0, len(rules.Data))
		for _, r := range rules.Data {
			if rule, ok := r.(map[string]any); ok {
				set = append(set, rule)
			}
		}
		ruleSets = append(ruleSets, set)
	}
	// The attached groups apply together, so their rules are judged as one
	// layer.
	typedOpen, err = ociOpenIngressRules(allTyped)
	if err != nil {
		return nil, nil, false, err
	}
	dictOpen, _ = ociNsgIngressVerdict(ruleSets)
	// No NSG attached falls back to the subnet's default posture, which OCI
	// leaves open. NSGs that are attached but match nothing are a deliberate
	// lock-down and count as closed.
	return typedOpen, dictOpen, nsgCount == 0 || len(typedOpen) > 0, nil
}

// ociNsgIngressVerdict evaluates the ingress rules of a set of attached network
// security groups (one inner slice of rule dicts per NSG) and returns the rules
// that admit traffic from any address, plus whether the set admits ingress at
// all. No NSG attached (an empty outer slice) falls back to the subnet's default
// posture, which OCI leaves open, so it counts as admitting ingress. NSGs that
// are attached but whose rules never match — including NSGs with empty rule
// lists — are a deliberate lock-down and count as closed.
func ociNsgIngressVerdict(nsgRuleSets [][]map[string]any) ([]any, bool) {
	openRules := []any{}
	for _, rules := range nsgRuleSets {
		for _, rule := range rules {
			if ociNsgRuleOpensIngress(rule) {
				openRules = append(openRules, rule)
			}
		}
	}
	return openRules, len(nsgRuleSets) == 0 || len(openRules) > 0
}

// ociSecurityListRuleOpensIngress reports whether a VCN security-list ingress
// rule dict admits traffic to a service port from any address. Security-list
// ingress rules are inherently inbound, so they carry no direction field and
// the direction is supplied here. The dict is the deprecated shape of the same
// rule the security rule resource carries, so it is decided by the same
// predicate.
func ociSecurityListRuleOpensIngress(rule map[string]any) bool {
	sourceType, _ := rule["sourceType"].(string)
	source, _ := rule["source"].(string)
	protocol, _ := rule["protocol"].(string)
	return ociRuleValuesOpenIngress(ociIngressRuleValues{
		direction:  securityRuleIngress,
		sourceType: sourceType,
		source:     source,
		protocol:   protocol,
	})
}

// ociCollectOpenSecurityListRules inspects the ingress rules of the security
// lists associated with a subnet and returns the ones that open a port to the
// internet, judged together across the lists (ociOpenIngressRules), plus
// whether the security-list layer admits ingress. With no security
// list resolvable the subnet falls back to OCI's default open posture, so an
// empty set counts as admitting ingress (matching the "no firewall == open"
// network security group convention).
func ociCollectOpenSecurityListRules(securityLists []any) (typedOpen []any, dictOpen []any, allowsIngress bool, err error) {
	if len(securityLists) == 0 {
		return nil, nil, true, nil
	}
	dictOpen = []any{}
	allTyped := []any{}
	for _, s := range securityLists {
		sl, ok := s.(*mqlOciNetworkSecurityList)
		if !ok {
			continue
		}

		typedRules := sl.GetIngressRules()
		if typedRules.Error != nil {
			return nil, nil, false, typedRules.Error
		}
		allTyped = append(allTyped, typedRules.Data...)

		rules := sl.GetIngressSecurityRules()
		if rules.Error != nil {
			return nil, nil, false, rules.Error
		}
		for _, r := range rules.Data {
			if rule, ok := r.(map[string]any); ok && ociSecurityListRuleOpensIngress(rule) {
				dictOpen = append(dictOpen, rule)
			}
		}
	}
	// A subnet's security lists apply together, so their rules are judged as
	// one layer.
	typedOpen, err = ociOpenIngressRules(allTyped)
	if err != nil {
		return nil, nil, false, err
	}
	return typedOpen, dictOpen, len(typedOpen) > 0, nil
}

// ociRouteTableReachesInternet reports whether a route table forwards a default
// route to an enabled internet gateway: a route whose destination admits the
// internet as netx judges it, such as 0.0.0.0/0 or ::/0. A default route to a
// NAT gateway, DRG, or service gateway is outbound-only or internal and does not
// make the subnet internet-reachable. When the target internet gateway cannot be
// resolved (for example it lives in another compartment), the default route is
// treated as internet-reaching rather than silently dropped.
func ociRouteTableReachesInternet(rt *mqlOciNetworkRouteTable) (bool, error) {
	if rt == nil {
		return false, nil
	}
	routes := rt.GetRoutes()
	if routes.Error != nil {
		return false, routes.Error
	}
	for _, r := range routes.Data {
		route, ok := r.(*mqlOciNetworkRouteTableRoute)
		if !ok {
			continue
		}
		dest := route.GetDestination()
		if dest.Error != nil {
			return false, dest.Error
		}
		if !netx.CoversInternet(dest.Data) {
			continue
		}
		targetType := route.GetTargetType()
		if targetType.Error != nil {
			return false, targetType.Error
		}
		if !strings.EqualFold(targetType.Data, "INTERNET_GATEWAY") {
			continue
		}
		igw := route.GetInternetGateway()
		if igw.Error != nil || igw.Data == nil {
			// Cannot confirm the gateway is disabled; a default route to an
			// internet gateway is treated as internet-reaching.
			return true, nil
		}
		enabled := igw.Data.GetIsEnabled()
		if enabled.Error != nil {
			return false, enabled.Error
		}
		if enabled.Data {
			return true, nil
		}
	}
	return false, nil
}

// ociSubnetReachesInternet reports whether a subnet's route table forwards a
// default route to an enabled internet gateway.
func ociSubnetReachesInternet(subnet *mqlOciNetworkSubnet) (bool, error) {
	if subnet == nil {
		return false, nil
	}
	rt := subnet.GetRouteTable()
	if rt.Error != nil {
		return false, rt.Error
	}
	return ociRouteTableReachesInternet(rt.Data)
}

// ociVnicReachesInternet reports whether traffic on a VNIC is routed to an
// enabled internet gateway, reading the route table that actually governs the
// interface.
//
// OCI per-resource routing lets a VNIC carry a route table of its own, and that
// table, not the subnet's, decides where the interface's traffic goes. Judging
// the subnet alone is wrong in both directions: a VNIC routed to an internet
// gateway from a subnet with no such route reads as unreachable, and a VNIC
// routed away from one on a subnet that has it reads as reachable.
//
// A VNIC that names a route table the scan could not read is an unknown, not a
// closed one, so it counts as internet-reaching. An unreadable route table must
// not be the reason an instance is reported as protected, which is the same
// reason an unresolvable internet gateway counts as internet-reaching.
//
// Only a VNIC with no route table of its own falls back to the subnet's.
func ociVnicReachesInternet(vnic *mqlOciComputeVnic, subnet *mqlOciNetworkSubnet) (bool, error) {
	if vnic != nil {
		rt := vnic.GetRouteTable()
		if rt.Error != nil {
			return true, nil
		}
		if rt.Data != nil {
			return ociRouteTableReachesInternet(rt.Data)
		}
	}
	return ociSubnetReachesInternet(subnet)
}

// ociIngressOpen reports whether ingress from any address is admitted. OCI
// evaluates the union of network security group and security-list rules, so the
// path is open when either an actual NSG rule admits any address or the
// security-list layer admits ingress.
func ociIngressOpen(nsgOpenRuleCount int, securityListAllows bool) bool {
	return nsgOpenRuleCount > 0 || securityListAllows
}

// ociSubnetGate captures the subnet conditions that gate internet
// reachability: whether the subnet prohibits internet ingress, whether it
// routes a default route to an enabled internet gateway, and whether its own
// security lists admit ingress from any address.
type ociSubnetGate struct {
	prohibitsIngress   bool
	routesToInternet   bool
	securityListAllows bool
}

// ociAnySubnetReachable reports whether any single subnet both permits internet
// ingress and routes to an internet gateway. The conjunction is evaluated per
// subnet: a subnet that permits ingress but has no internet route, combined with
// a different subnet that routes out but prohibits ingress, does not make a
// resource reachable.
func ociAnySubnetReachable(gates []ociSubnetGate) bool {
	for _, g := range gates {
		if !g.prohibitsIngress && g.routesToInternet {
			return true
		}
	}
	return false
}

// ociAnySubnetAdmitsInternet reports whether any single subnet satisfies every
// condition at once: it permits internet ingress, routes to an internet
// gateway, and admits ingress from any address through either the NSG layer
// (which attaches to the resource, not the subnet) or its own security lists.
//
// Evaluating the security-list layer per subnet rather than over the union
// matters for a multi-subnet load balancer: a hardened public subnet paired
// with a private subnet carrying the wide-open default VCN security list must
// not combine into a reachable verdict.
func ociAnySubnetAdmitsInternet(gates []ociSubnetGate, nsgOpenRuleCount int) bool {
	for _, g := range gates {
		if g.prohibitsIngress || !g.routesToInternet {
			continue
		}
		if ociIngressOpen(nsgOpenRuleCount, g.securityListAllows) {
			return true
		}
	}
	return false
}

// ociIpIsPublic decides whether one of a load balancer's IP addresses faces
// the internet.
//
// isPublic is optional on both load balancer SDK models. Absent does not mean
// private: a balancer that is not marked private is public, so defaulting the
// missing flag to false would clear a genuinely internet-facing balancer and
// report it as unreachable.
func ociIpIsPublic(isPublic *bool, lbIsPrivate bool) bool {
	if isPublic != nil {
		return *isPublic
	}
	return !lbIsPrivate
}

// ociLbAddress is the shape the two load balancer address resources share.
// Classic and network load balancer addresses are separate resources because
// only one of them carries an IP version, but the exposure question reads the
// same field on both.
type ociLbAddress interface {
	GetIsPublic() *plugin.TValue[bool]
}

// ociLoadBalancerHasPublicIp reports whether any of a load balancer's addresses
// is internet-facing. It takes the address resources, which is what carries the
// isPublic flag; the deprecated ipAddresses dicts implement no accessor, so
// every one of them would be skipped.
//
// A private balancer short-circuits: its addresses are internal whatever the
// individual flags say. isPublic is optional on both load balancer SDK models,
// so an address that reports null for it falls back to the balancer's own
// private flag, for the same reason ociIpIsPublic does: absent does not mean
// private, and defaulting it to false clears a genuinely internet-facing
// balancer.
//
// A list with nothing readable in it is the same unknown as an absent flag, so
// on a balancer that is not private it reports public. A balancer that is not
// private answers on a public address by definition, and an address list that
// could not be read must not be the reason it is reported as protected.
func ociLoadBalancerHasPublicIp(addresses []any, isPrivate bool) bool {
	if isPrivate {
		return false
	}
	read := 0
	for _, e := range addresses {
		addr, ok := e.(ociLbAddress)
		if !ok {
			continue
		}
		read++
		pub := addr.GetIsPublic()
		if pub.Error != nil {
			// The flag could not be read. Not private, so the address counts as
			// public rather than silently clearing the balancer.
			return true
		}
		if pub.IsNull() {
			// The balancer did not report the flag. Not private, so treat the
			// address as public rather than silently clearing the balancer.
			return true
		}
		if pub.Data {
			return true
		}
	}
	return read == 0
}

// ociWhitelistOpensInternet reports whether an access-control allow-list admits
// the internet: its entries, taken together, as netx judges them, with the bare
// wildcard 0.0.0.0 read as every address. Unlike a security-group rule set, an
// *empty* allow-list with access control enabled denies everyone, so it reads
// closed. Entries that are not addresses (a VCN OCID, a service name) are left
// out.
func ociWhitelistOpensInternet(ranges []any) bool {
	entries := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if s, ok := r.(string); ok {
			entries = append(entries, s)
		}
	}
	set, _ := netx.ParseAddressSet(entries, netx.ParseOptions{UnspecifiedIsAny: true})
	return set.AdmitsInternet()
}

// exposure breaks down whether the compute instance is reachable from the
// internet: a VNIC with a public IP, on a subnet that does not prohibit internet
// ingress, whose attached network security groups admit inbound from any address
// (or that has no NSG attached — OCI's default security list opens SSH to the
// internet, so an NSG-less VNIC on an unrestricted subnet is treated as open,
// matching the "no firewall == open" convention used by the other providers).
func (i *mqlOciComputeInstance) exposure() (*mqlOciNetworkExposure, error) {
	id := i.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	vnics := i.GetVnics()
	if vnics.Error != nil {
		return nil, vnics.Error
	}

	hasPublicIp := false
	securityGroupAllowsIngress := false
	securityListAllowsIngress := false
	hasRouteToInternet := false
	internetReachable := false
	openRules := []any{}
	internetRules := []any{}

	for _, v := range vnics.Data {
		vnic, ok := v.(*mqlOciComputeVnic)
		if !ok {
			continue
		}

		pub := vnic.GetPublicIp()
		if pub.Error != nil {
			return nil, pub.Error
		}
		// publicIp carries only IPv4. OCI IPv6 global unicast addresses are
		// publicly routed once the route table forwards ::/0 to an internet
		// gateway, so a dual-stack or IPv6-only VNIC with no IPv4 public address
		// is still internet-facing and must not read as private.
		v6 := vnic.GetIpv6Addresses()
		if v6.Error != nil {
			return nil, v6.Error
		}
		vnicHasPublicIp := strings.TrimSpace(pub.Data) != "" || ociAnyPublicIpv6(v6.Data)
		if vnicHasPublicIp {
			hasPublicIp = true
		}

		// Subnet-level gates: a subnet that prohibits internet ingress blocks
		// reachability and its security lists decide the security-list layer.
		// Routing is read separately, because the VNIC can override it.
		subnetProhibits := false
		var slOpenRules, slInternetRules []any
		// Default open so an unresolvable subnet fails toward "reachable"
		// rather than silently clearing the resource. subnetResolved keeps that
		// assumption out of the reported securityListAllowsIngress field, which
		// must not claim a security list admits ingress when none was read.
		slAllows := true
		subnetResolved := false
		subnet := vnic.GetSubnet()
		if subnet.Error != nil {
			return nil, subnet.Error
		}
		if subnet.Data != nil {
			subnetResolved = true
			p := subnet.Data.GetProhibitInternetIngress()
			if p.Error != nil {
				return nil, p.Error
			}
			subnetProhibits = p.Data

			sls := subnet.Data.GetSecurityLists()
			if sls.Error != nil {
				return nil, sls.Error
			}
			var err error
			slInternetRules, slOpenRules, slAllows, err = ociCollectOpenSecurityListRules(sls.Data)
			if err != nil {
				return nil, err
			}
		}

		// Routing is decided by the VNIC's own route table when it has one and
		// by the subnet's otherwise, so it is read outside the subnet block: a
		// VNIC that overrides its subnet's routing answers on its own table
		// whatever the subnet's says.
		vnicRoutesToInternet, err := ociVnicReachesInternet(vnic, subnet.Data)
		if err != nil {
			return nil, err
		}

		// Network security groups attached to this VNIC.
		nsgs := vnic.GetSecurityGroups()
		if nsgs.Error != nil {
			return nil, nsgs.Error
		}
		nsgInternetRules, nsgOpenRules, nsgAllows, err := ociCollectOpenNsgRules(nsgs.Data)
		if err != nil {
			return nil, err
		}
		openRules = append(openRules, nsgOpenRules...)
		openRules = append(openRules, slOpenRules...)
		internetRules = append(internetRules, nsgInternetRules...)
		internetRules = append(internetRules, slInternetRules...)

		// securityGroupAllowsIngress reflects the NSG verdict alone (no NSG counts
		// as open) so a user seeing it false can conclude no NSG admits traffic.
		if nsgAllows {
			securityGroupAllowsIngress = true
		}
		if subnetResolved && slAllows {
			securityListAllowsIngress = true
		}
		if vnicRoutesToInternet {
			hasRouteToInternet = true
		}

		// OCI evaluates the union of NSG and security-list rules, so ingress is
		// open when either an actual NSG rule or the subnet's security list admits
		// any address. Reachability additionally requires a public IP, a subnet
		// that permits internet ingress, and a default route to an internet
		// gateway.
		ingressOpen := ociIngressOpen(len(nsgInternetRules), slAllows)
		if vnicHasPublicIp && !subnetProhibits && vnicRoutesToInternet && ingressOpen {
			internetReachable = true
		}
	}

	res, err := CreateResource(i.MqlRuntime, "oci.network.exposure", ociExposureFields(
		i.MqlRuntime,
		"oci.compute.instance/"+id.Data+"/exposure",
		map[string]*llx.RawData{
			"internetReachable":          llx.BoolData(internetReachable),
			"hasPublicIp":                llx.BoolData(hasPublicIp),
			"securityGroupAllowsIngress": llx.BoolData(securityGroupAllowsIngress),
			"securityListAllowsIngress":  llx.BoolData(securityListAllowsIngress),
			"hasRouteToInternet":         llx.BoolData(hasRouteToInternet),
		},
		openRules,
		internetRules,
		i.GetSecurityAttributes(),
	))
	if err != nil {
		return nil, err
	}
	return res.(*mqlOciNetworkExposure), nil
}

// ociExposureFields completes an exposure's field set with the Zero Trust
// Packet Routing facts, which are the same computation on every resource that
// has an exposure.
//
// They are added here rather than at each call site because getting them wrong
// is directional: zprEnforced false leaves internetReachable reading as an
// opening, and true is what suppresses it. One implementation means one place
// where that decision is made, and one place a reader has to check it.
//
// A resource whose securityAttributes could not be read is treated as carrying
// none, so zprEnforced is false and the opening still shows.
// The open ingress rules are set here for the same reason: the deprecated dict
// list and the security rule resources that replace it have to describe the
// same set, and pairing them at one place is what keeps them from drifting as
// the callers change.
func ociExposureFields(
	runtime *plugin.Runtime,
	id string,
	fields map[string]*llx.RawData,
	openRules []any,
	internetRules []any,
	securityAttributes *plugin.TValue[map[string]any],
) map[string]*llx.RawData {
	conn := runtime.Connection.(*connection.OciConnection)

	attributes := map[string]any{}
	if securityAttributes != nil && securityAttributes.Error == nil && securityAttributes.Data != nil {
		attributes = securityAttributes.Data
	}

	if openRules == nil {
		openRules = []any{}
	}
	if internetRules == nil {
		internetRules = []any{}
	}

	fields["__id"] = llx.StringData(id)
	fields["openIngressRules"] = llx.ArrayData(openRules, types.Dict)
	fields["internetIngressRules"] = llx.ArrayData(internetRules, types.Resource("oci.network.securityRule"))
	fields["securityAttributes"] = llx.MapData(attributes, types.Dict)
	fields["zprEnforced"] = llx.BoolData(ociZprEnforced(ociZprStateFor(conn), attributes))
	return fields
}

// appliedSecurityAttributes resolves the exposure's own attribute map, so the
// enforcing-or-auditing question can be answered from the exposure without
// going back to the resource it was built for.
func (e *mqlOciNetworkExposure) appliedSecurityAttributes() ([]any, error) {
	return ociAppliedSecurityAttributes(e.MqlRuntime, e.__id, e.SecurityAttributes.Data)
}

// zprPolicies lists the Zero Trust Packet Routing policies in the tenancy.
//
// The policies are not narrowed to the ones governing this resource: deciding
// that requires reading the Zero Trust Packet Routing Policy Language, and a
// wrong reading would drop the policy that actually denies the traffic. The
// full set is returned so a caller can inspect the statements themselves.
func (e *mqlOciNetworkExposure) zprPolicies() ([]any, error) {
	obj, err := CreateResource(e.MqlRuntime, "oci.zpr", nil)
	if err != nil {
		return nil, err
	}

	policies := obj.(*mqlOciZpr).GetPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	return policies.Data, nil
}

// exposure breaks down whether the load balancer is reachable from the internet:
// it is not private, carries a public IP, has at least one listener accepting
// traffic, and its attached network security groups admit inbound from any
// address (or it has no NSG attached, OCI's default open posture). NSGs are
// inspected so a public load balancer fronted by a restrictive NSG is not
// reported reachable, matching the instance path.
func (l *mqlOciLoadBalancerLoadBalancer) exposure() (*mqlOciNetworkExposure, error) {
	id := l.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	isPrivate := l.GetIsPrivate()
	if isPrivate.Error != nil {
		return nil, isPrivate.Error
	}

	// The address resources, not the deprecated ipAddresses dicts: a dict is a
	// map with no isPublic accessor on it, so reading the verdict from that
	// field skipped every entry and made hasPublicIp permanently false.
	addresses := l.GetAddresses()
	if addresses.Error != nil {
		return nil, addresses.Error
	}
	hasPublicIp := ociLoadBalancerHasPublicIp(addresses.Data, isPrivate.Data)

	listeners := l.GetListeners()
	if listeners.Error != nil {
		return nil, listeners.Error
	}
	hasListener := len(listeners.Data) > 0

	nsgs := l.GetSecurityGroups()
	if nsgs.Error != nil {
		return nil, nsgs.Error
	}
	nsgInternetRules, nsgOpenRules, securityGroupAllowsIngress, err := ociCollectOpenNsgRules(nsgs.Data)
	if err != nil {
		return nil, err
	}
	openRules := append([]any{}, nsgOpenRules...)
	internetRules := append([]any{}, nsgInternetRules...)

	// Subnet gates: aggregate the load balancer's subnets. It is reachable via a
	// subnet that permits internet ingress and routes to an internet gateway.
	subnets := l.GetSubnets()
	if subnets.Error != nil {
		return nil, subnets.Error
	}
	// A load balancer is reachable only via a subnet that both permits internet
	// ingress and routes to an internet gateway, so the two conditions are
	// captured per subnet rather than aggregated independently.
	gates := make([]ociSubnetGate, 0, len(subnets.Data))
	hasRouteToInternet := false
	securityListAllowsIngress := false
	for _, s := range subnets.Data {
		subnet, ok := s.(*mqlOciNetworkSubnet)
		if !ok {
			continue
		}
		prohibit := subnet.GetProhibitInternetIngress()
		if prohibit.Error != nil {
			return nil, prohibit.Error
		}
		reaches, err := ociSubnetReachesInternet(subnet)
		if err != nil {
			return nil, err
		}
		if reaches {
			hasRouteToInternet = true
		}

		sls := subnet.GetSecurityLists()
		if sls.Error != nil {
			return nil, sls.Error
		}
		// Evaluate this subnet's security lists on their own: a rule that is
		// open on a private subnet must not combine with a different subnet's
		// internet route into a reachable verdict.
		slInternetRules, slOpenRules, slAllows, err := ociCollectOpenSecurityListRules(sls.Data)
		if err != nil {
			return nil, err
		}
		openRules = append(openRules, slOpenRules...)
		internetRules = append(internetRules, slInternetRules...)
		if slAllows {
			securityListAllowsIngress = true
		}

		gates = append(gates, ociSubnetGate{
			prohibitsIngress:   prohibit.Data,
			routesToInternet:   reaches,
			securityListAllows: slAllows,
		})
	}

	// Reachability requires a public IP, a listener, and a single subnet that
	// permits internet ingress, routes to an internet gateway, and admits
	// ingress through the NSG or its own security lists.
	internetReachable := hasPublicIp && hasListener && ociAnySubnetAdmitsInternet(gates, len(nsgInternetRules))

	res, err := CreateResource(l.MqlRuntime, "oci.network.exposure", ociExposureFields(
		l.MqlRuntime,
		"oci.loadBalancer.loadBalancer/"+id.Data+"/exposure",
		map[string]*llx.RawData{
			"internetReachable":          llx.BoolData(internetReachable),
			"hasPublicIp":                llx.BoolData(hasPublicIp),
			"securityGroupAllowsIngress": llx.BoolData(securityGroupAllowsIngress),
			"securityListAllowsIngress":  llx.BoolData(securityListAllowsIngress),
			"hasRouteToInternet":         llx.BoolData(hasRouteToInternet),
		},
		openRules,
		internetRules,
		l.GetSecurityAttributes(),
	))
	if err != nil {
		return nil, err
	}
	return res.(*mqlOciNetworkExposure), nil
}

// exposure breaks down whether the network load balancer is reachable from the
// internet. The shape mirrors the Load Balancer path - a public IP, at least
// one listener, and a subnet that both permits internet ingress and routes to
// an internet gateway, with the network security group or security list
// admitting inbound from any address - but a network load balancer sits on a
// single subnet rather than a list, so there is exactly one gate to evaluate.
func (n *mqlOciNetworkLoadBalancerLoadBalancer) exposure() (*mqlOciNetworkExposure, error) {
	id := n.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	isPrivate := n.GetIsPrivate()
	if isPrivate.Error != nil {
		return nil, isPrivate.Error
	}

	// The address resources, for the same reason as the classic load balancer:
	// the deprecated ipAddresses dicts carry no isPublic accessor.
	addresses := n.GetAddresses()
	if addresses.Error != nil {
		return nil, addresses.Error
	}
	hasPublicIp := ociLoadBalancerHasPublicIp(addresses.Data, isPrivate.Data)

	listeners := n.GetListeners()
	if listeners.Error != nil {
		return nil, listeners.Error
	}
	hasListener := len(listeners.Data) > 0

	nsgs := n.GetSecurityGroups()
	if nsgs.Error != nil {
		return nil, nsgs.Error
	}
	nsgInternetRules, nsgOpenRules, securityGroupAllowsIngress, err := ociCollectOpenNsgRules(nsgs.Data)
	if err != nil {
		return nil, err
	}
	openRules := append([]any{}, nsgOpenRules...)
	internetRules := append([]any{}, nsgInternetRules...)

	subnetVal := n.GetSubnet()
	if subnetVal.Error != nil {
		return nil, subnetVal.Error
	}

	gates := make([]ociSubnetGate, 0, 1)
	hasRouteToInternet := false
	securityListAllowsIngress := false
	if subnet := subnetVal.Data; subnet != nil {
		prohibit := subnet.GetProhibitInternetIngress()
		if prohibit.Error != nil {
			return nil, prohibit.Error
		}
		reaches, err := ociSubnetReachesInternet(subnet)
		if err != nil {
			return nil, err
		}
		hasRouteToInternet = reaches

		sls := subnet.GetSecurityLists()
		if sls.Error != nil {
			return nil, sls.Error
		}
		slInternetRules, slOpenRules, slAllows, err := ociCollectOpenSecurityListRules(sls.Data)
		if err != nil {
			return nil, err
		}
		openRules = append(openRules, slOpenRules...)
		internetRules = append(internetRules, slInternetRules...)
		securityListAllowsIngress = slAllows

		gates = append(gates, ociSubnetGate{
			prohibitsIngress:   prohibit.Data,
			routesToInternet:   reaches,
			securityListAllows: slAllows,
		})
	}

	internetReachable := hasPublicIp && hasListener && ociAnySubnetAdmitsInternet(gates, len(nsgInternetRules))

	res, err := CreateResource(n.MqlRuntime, "oci.network.exposure", ociExposureFields(
		n.MqlRuntime,
		"oci.networkLoadBalancer.loadBalancer/"+id.Data+"/exposure",
		map[string]*llx.RawData{
			"internetReachable":          llx.BoolData(internetReachable),
			"hasPublicIp":                llx.BoolData(hasPublicIp),
			"securityGroupAllowsIngress": llx.BoolData(securityGroupAllowsIngress),
			"securityListAllowsIngress":  llx.BoolData(securityListAllowsIngress),
			"hasRouteToInternet":         llx.BoolData(hasRouteToInternet),
		},
		openRules,
		internetRules,
		n.GetSecurityAttributes(),
	))
	if err != nil {
		return nil, err
	}
	return res.(*mqlOciNetworkExposure), nil
}

// internetReachable reports whether the autonomous database listener is
// reachable from the public internet: it has a public endpoint and either
// access control is disabled or its allow-list admits any address. mTLS may
// still be required to connect, but the endpoint is reachable.
func (a *mqlOciDatabaseAutonomousDatabase) internetReachable() (bool, error) {
	privateEndpoint := a.GetPrivateEndpointIp()
	if privateEndpoint.Error != nil {
		return false, privateEndpoint.Error
	}
	whitelist := a.GetWhitelistedIps()
	if whitelist.Error != nil {
		return false, whitelist.Error
	}
	accessControl := a.GetIsAccessControlEnabled()
	if accessControl.Error != nil {
		return false, accessControl.Error
	}
	publicAccess := a.cachePublicEndpoint != "" || a.cachePublicConnectionUrls != nil
	return adbInternetReachable(privateEndpoint.Data, publicAccess, whitelist.Data, accessControl.Data), nil
}

// adbInternetReachable decides autonomous database reachability from its
// network settings.
//
// A private endpoint database is reachable only inside the VCN unless public
// access is also allowed on it, in which case OCI publishes a public endpoint
// and the allow-list governs that endpoint exactly as it does for a public
// database. Reading every private endpoint database as closed missed one whose
// public access list admits any address.
//
// isAccessControlEnabled governs only Exadata Cloud@Customer databases; for
// Autonomous Database Serverless - the default, and the great majority of
// deployments - OCI ignores it and enforces whitelistedIps instead. So the
// allow list decides whenever there is one, for either platform.
func adbInternetReachable(privateEndpointIp string, publicAccess bool, whitelist []any, accessControlEnabled bool) bool {
	if strings.TrimSpace(privateEndpointIp) != "" {
		return publicAccess && ociWhitelistOpensInternet(whitelist)
	}
	if len(whitelist) > 0 {
		return ociWhitelistOpensInternet(whitelist)
	}
	// An empty allow list means "no ACL at all" on serverless (reachable), but
	// on Exadata Cloud@Customer with access control enabled it denies everyone.
	return !accessControlEnabled
}

// ociSubnetEndpointExposure builds the exposure for an endpoint that sits on
// one subnet behind a set of network security groups and listens without a
// separately modeled listener, such as a Kubernetes API endpoint or a cache
// cluster. It is reachable when it has a public IP and its subnet permits
// internet ingress, routes to an internet gateway, and admits any address
// through the network security groups or the subnet's own security lists.
func ociSubnetEndpointExposure(
	runtime *plugin.Runtime,
	id string,
	hasPublicIp bool,
	subnet *mqlOciNetworkSubnet,
	nsgs []any,
	securityAttributes map[string]any,
) (*mqlOciNetworkExposure, error) {
	nsgInternetRules, nsgOpenRules, securityGroupAllowsIngress, err := ociCollectOpenNsgRules(nsgs)
	if err != nil {
		return nil, err
	}
	openRules := append([]any{}, nsgOpenRules...)
	internetRules := append([]any{}, nsgInternetRules...)

	gates := make([]ociSubnetGate, 0, 1)
	hasRouteToInternet := false
	securityListAllowsIngress := false
	if subnet != nil {
		prohibit := subnet.GetProhibitInternetIngress()
		if prohibit.Error != nil {
			return nil, prohibit.Error
		}
		reaches, err := ociSubnetReachesInternet(subnet)
		if err != nil {
			return nil, err
		}
		hasRouteToInternet = reaches

		sls := subnet.GetSecurityLists()
		if sls.Error != nil {
			return nil, sls.Error
		}
		slInternetRules, slOpenRules, slAllows, err := ociCollectOpenSecurityListRules(sls.Data)
		if err != nil {
			return nil, err
		}
		openRules = append(openRules, slOpenRules...)
		internetRules = append(internetRules, slInternetRules...)
		securityListAllowsIngress = slAllows

		gates = append(gates, ociSubnetGate{
			prohibitsIngress:   prohibit.Data,
			routesToInternet:   reaches,
			securityListAllows: slAllows,
		})
	}

	internetReachable := hasPublicIp && ociAnySubnetAdmitsInternet(gates, len(nsgInternetRules))

	if securityAttributes == nil {
		securityAttributes = map[string]any{}
	}
	res, err := CreateResource(runtime, "oci.network.exposure", ociExposureFields(
		runtime,
		id,
		map[string]*llx.RawData{
			"internetReachable":          llx.BoolData(internetReachable),
			"hasPublicIp":                llx.BoolData(hasPublicIp),
			"securityGroupAllowsIngress": llx.BoolData(securityGroupAllowsIngress),
			"securityListAllowsIngress":  llx.BoolData(securityListAllowsIngress),
			"hasRouteToInternet":         llx.BoolData(hasRouteToInternet),
		},
		openRules,
		internetRules,
		&plugin.TValue[map[string]any]{Data: securityAttributes, State: plugin.StateIsSet},
	))
	if err != nil {
		return nil, err
	}
	return res.(*mqlOciNetworkExposure), nil
}

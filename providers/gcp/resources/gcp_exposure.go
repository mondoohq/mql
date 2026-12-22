// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/compute/v1"
)

// gkeControlPlaneInternetReachable derives whether a GKE cluster's control
// plane (Kubernetes API server) is reachable from the public internet.
//
// It is reachable when the public IP endpoint is enabled AND either:
//   - master authorized networks is NOT enforced (any source IP may connect), or
//   - the authorized-networks allowlist admits the internet: 0.0.0.0/0, ::/0,
//     or ranges that together cover most of it (see internetSourceFamilies).
//
// It is also reachable, whatever the IP endpoint settings are, when the DNS
// endpoint answers traffic from outside Google Cloud: authorized networks apply
// to the IP endpoints only.
//
// With neither, the control plane is private and not internet-reachable.
func gkeControlPlaneInternetReachable(dnsAllowExternalTraffic, publicEndpointEnabled, authorizedNetworksEnforced bool, authorizedCIDRs []string) bool {
	if dnsAllowExternalTraffic {
		return true
	}
	if !publicEndpointEnabled {
		return false
	}
	if !authorizedNetworksEnforced {
		return true
	}
	ranges := make([]any, 0, len(authorizedCIDRs))
	for _, c := range authorizedCIDRs {
		ranges = append(ranges, c)
	}
	v4, v6 := internetSourceFamilies(ranges)
	return v4 || v6
}

func (g *mqlGcpProjectGkeServiceCluster) controlPlaneInternetReachable() (bool, error) {
	if g.ControlPlanePublicEndpointEnabled.Error != nil {
		return false, g.ControlPlanePublicEndpointEnabled.Error
	}
	if g.MasterAuthorizedNetworksAllowed.Error != nil {
		return false, g.MasterAuthorizedNetworksAllowed.Error
	}
	if g.MasterAuthorizedNetworksCidrs.Error != nil {
		return false, g.MasterAuthorizedNetworksCidrs.Error
	}

	// Null when the cluster reports no endpoint configuration, or none for DNS:
	// external DNS traffic is off by default.
	if g.ControlPlaneEndpoints.Error != nil {
		return false, g.ControlPlaneEndpoints.Error
	}
	dnsAllowExternalTraffic := false
	if endpoints := g.ControlPlaneEndpoints.Data; endpoints != nil {
		if endpoints.DnsAllowExternalTraffic.Error != nil {
			return false, endpoints.DnsAllowExternalTraffic.Error
		}
		dnsAllowExternalTraffic = endpoints.DnsAllowExternalTraffic.Data
	}

	cidrs := make([]string, 0, len(g.MasterAuthorizedNetworksCidrs.Data))
	for _, raw := range g.MasterAuthorizedNetworksCidrs.Data {
		if s, ok := raw.(string); ok {
			cidrs = append(cidrs, s)
		}
	}

	return gkeControlPlaneInternetReachable(
		dnsAllowExternalTraffic,
		g.ControlPlanePublicEndpointEnabled.Data,
		g.MasterAuthorizedNetworksAllowed.Data,
		cidrs,
	), nil
}

// policyAppliesInRegion reports whether a network firewall policy is enforced
// on an instance in instanceRegion. A global policy (empty policyRegionUrl)
// applies everywhere; a regional one only in its own region. An unknown
// instance region keeps the policy.
func policyAppliesInRegion(policyRegionUrl, instanceRegion string) bool {
	if policyRegionUrl == "" || instanceRegion == "" {
		return true
	}
	return RegionNameFromRegionUrl(policyRegionUrl) == instanceRegion
}

// regionFromZoneName returns the region a zone belongs to, for example
// "us-central1" for "us-central1-a". It returns "" for a name that does not
// have the region-letter shape.
func regionFromZoneName(zone string) string {
	before, after, ok := strings.CutLast(zone, "-")
	if !ok || before == "" || after == "" {
		return ""
	}
	return before
}

// firewallTargetsInstance reports whether a firewall rule's targeting applies to
// an instance. A rule with no target tags and no target service accounts applies
// to every instance in its network; otherwise it applies only when a target tag
// or target service account matches the instance.
func firewallTargetsInstance(targetTags, targetServiceAccounts []any, instanceTags, instanceServiceAccounts map[string]bool) bool {
	if len(targetTags) == 0 && len(targetServiceAccounts) == 0 {
		return true
	}
	for _, t := range targetTags {
		if tag, ok := t.(string); ok && instanceTags[tag] {
			return true
		}
	}
	for _, sa := range targetServiceAccounts {
		if email, ok := sa.(string); ok && instanceServiceAccounts[email] {
			return true
		}
	}
	return false
}

// firewallProtocolAll is the wildcard protocol on a VPC firewall rule's layer 4
// match. Compute spells it "all".
const firewallProtocolAll = "all"

// gcpProtocolAliases folds the spellings a layer 4 match may carry onto one
// name, so an IANA protocol number and its name compare equal.
var gcpProtocolAliases = map[string]string{
	"1":       "icmp",
	"6":       "tcp",
	"17":      "udp",
	"47":      "gre",
	"50":      "esp",
	"51":      "ah",
	"58":      "ipv6-icmp",
	"94":      "ipip",
	"132":     "sctp",
	"icmpv6":  "ipv6-icmp",
	"icmp-v6": "ipv6-icmp",
}

// normalizeFirewallProtocol lowercases a protocol and resolves its numeric
// aliases. An absent protocol reads as the wildcard, which is how Compute treats
// a match that names none.
func normalizeFirewallProtocol(protocol string) string {
	p := strings.ToLower(strings.TrimSpace(protocol))
	if p == "" {
		return firewallProtocolAll
	}
	if name, ok := gcpProtocolAliases[p]; ok {
		return name
	}
	return p
}

// firewallProtocolCovers reports whether a rule for protocol outer matches every
// packet a rule for protocol inner matches. The wildcard covers everything;
// otherwise the two protocols must be the same.
func firewallProtocolCovers(outer, inner string) bool {
	o, i := normalizeFirewallProtocol(outer), normalizeFirewallProtocol(inner)
	return o == firewallProtocolAll || o == i
}

// firewallPortRange is an inclusive port span taken from one entry of a layer 4
// match's port list. A match that names no ports covers every port of its
// protocol and carries no range (fwLayer4).
type firewallPortRange struct {
	from int64
	to   int64
}

// parseFirewallPortSpec parses a single port entry, which is either one port
// ("22") or an inclusive range ("20-25"). Anything else returns false; a caller
// that cannot read a port must not pretend to know which ports it covers.
func parseFirewallPortSpec(spec string) (firewallPortRange, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return firewallPortRange{}, false
	}
	low, high, isRange := strings.Cut(s, "-")
	if !isRange {
		high = low
	}
	from, err := strconv.ParseInt(strings.TrimSpace(low), 10, 64)
	if err != nil {
		return firewallPortRange{}, false
	}
	to, err := strconv.ParseInt(strings.TrimSpace(high), 10, 64)
	if err != nil {
		return firewallPortRange{}, false
	}
	if from > to {
		from, to = to, from
	}
	return firewallPortRange{from: from, to: to}, true
}

func anyStringSet(items []any) map[string]bool {
	set := map[string]bool{}
	for _, i := range items {
		if s, ok := i.(string); ok && s != "" {
			set[s] = true
		}
	}
	return set
}

// instanceEffectiveFirewalls calls Compute's getEffectiveFirewalls for one
// network interface of an instance.
func instanceEffectiveFirewalls(runtime *plugin.Runtime, projectId, zone, instance, nic string) (*compute.InstancesGetEffectiveFirewallsResponse, error) {
	obj, err := NewResource(runtime, "gcp.project.computeService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlGcpProjectComputeService).effectiveFirewalls(zone, instance, nic)
}

// isReadRefusal reports whether a failed read means the data is out of reach
// (refused, disabled, or not found) rather than a failure worth surfacing.
func isReadRefusal(err error) bool {
	return classifyRefusal(err) != nil || isSkippable(err)
}

// fallbackChainParts builds the firewall stack of a network interface from
// the listings of the project that owns the interface's network: the host
// project under Shared VPC. It reads the VPC firewall rules and the network
// firewall policies; hierarchical policies are not readable this way and are
// left out. A listing that is refused becomes an unknown policy, which leaves
// the verdict unknown wherever its contents would decide it.
func fallbackChainParts(runtime *plugin.Runtime, networkUrl, region string, t fwTarget) (fwChainParts, []fwRuleOrigin, error) {
	var parts fwChainParts
	var origins []fwRuleOrigin

	networkProject, _, ok := parseNetworkURL(networkUrl)
	if !ok {
		parts.vpc = unknownFirewallPolicy()
		parts.network = []fwEvalPolicy{unknownFirewallPolicy()}
		return parts, nil, nil
	}

	obj, err := NewResource(runtime, "gcp.project.computeService", map[string]*llx.RawData{
		"projectId": llx.StringData(networkProject),
	})
	if err != nil {
		return parts, nil, err
	}
	svc := obj.(*mqlGcpProjectComputeService)

	vpcRules, vpcOrigins, err := fallbackVpcRules(svc, t, 0)
	switch {
	case err == nil:
		parts.vpc = fwEvalPolicy{rules: vpcRules}
		origins = append(origins, vpcOrigins...)
	case isReadRefusal(err):
		log.Debug().Str("project", networkProject).Err(err).Msg("could not read VPC firewall rules for instance exposure")
		parts.vpc = unknownFirewallPolicy()
	default:
		return parts, nil, err
	}

	policies := svc.GetFirewallPolicies()
	if policies.Error != nil {
		if !isReadRefusal(policies.Error) {
			return parts, nil, policies.Error
		}
		parts.network = []fwEvalPolicy{unknownFirewallPolicy()}
		return parts, origins, nil
	}
	var ranked []rankedPolicy
	if svc.firewallPoliciesIncomplete {
		ranked = append(ranked, rankedPolicy{policy: unknownFirewallPolicy()})
	}
	for _, p := range policies.Data {
		policy, ok := p.(*mqlGcpProjectComputeServiceFirewallPolicy)
		if !ok {
			continue
		}
		// A regional policy is enforced only on instances in its region.
		if !policyAppliesInRegion(policy.cacheRegionUrl, region) {
			continue
		}
		associations := policy.GetAssociations()
		if associations.Error != nil {
			return parts, nil, associations.Error
		}
		// An unassociated policy enforces nothing.
		associated, priority := policyAssociation(associations.Data, t.networkKey)
		if !associated {
			continue
		}
		rp := rankedPolicy{priority: priority, regional: policy.cacheRegionUrl != ""}
		rules := policy.GetRules()
		if rules.Error != nil {
			if !isReadRefusal(rules.Error) {
				return parts, nil, rules.Error
			}
			rp.policy = unknownFirewallPolicy()
			ranked = append(ranked, rp)
			continue
		}
		evalRules, ruleOrigins, ok := pairPolicyRules(policy.cacheRules, rules.Data, t, len(origins))
		if !ok {
			// The rule resources do not line up with the rules they were
			// built from, so no rule can be tied to its origin. The policy's
			// contents are unknown rather than guessed.
			log.Debug().Str("project", networkProject).Msg("firewall policy rules do not match their resources, treating the policy as unknown")
			rp.policy = unknownFirewallPolicy()
			ranked = append(ranked, rp)
			continue
		}
		origins = append(origins, ruleOrigins...)
		rp.policy.rules = evalRules
		ranked = append(ranked, rp)
	}
	parts.network = sortRankedPolicies(ranked)
	return parts, origins, nil
}

// pairPolicyRules ties a firewall policy's API rules to the rule resources
// rules() built from them, which map the non-nil API rules in order. It
// returns the rules that apply to the target, with refs starting at base, and
// false when the two lists differ in length: the position of a rule then says
// nothing about which resource it is.
func pairPolicyRules(apiRules []*compute.FirewallPolicyRule, resources []any, t fwTarget, base int) ([]fwEvalRule, []fwRuleOrigin, bool) {
	nonNil := make([]*compute.FirewallPolicyRule, 0, len(apiRules))
	for _, r := range apiRules {
		if r != nil {
			nonNil = append(nonNil, r)
		}
	}
	if len(nonNil) != len(resources) {
		return nil, nil, false
	}
	var evalRules []fwEvalRule
	var origins []fwRuleOrigin
	for i, r := range nonNil {
		er, ok := policyEvalRule(r, t, true, base+len(origins))
		if !ok {
			continue
		}
		origins = append(origins, fwRuleOrigin{resource: resources[i]})
		evalRules = append(evalRules, er)
	}
	return evalRules, origins, true
}

// firewallProject returns the project that owns a VPC firewall rule, read
// from its network URL. When the URL cannot be parsed it falls back to the
// instance's project, so the firewall resource never carries an empty
// projectId.
func firewallProject(networkUrl, instanceProject string) string {
	if project, _, ok := parseNetworkURL(networkUrl); ok && project != "" {
		return project
	}
	return instanceProject
}

// fallbackVpcRules reads the VPC firewall rules of the service's project that
// apply to the target. Refs start at base.
func fallbackVpcRules(svc *mqlGcpProjectComputeService, t fwTarget, base int) ([]fwEvalRule, []fwRuleOrigin, error) {
	firewalls := svc.GetFirewalls()
	if firewalls.Error != nil {
		return nil, nil, firewalls.Error
	}
	var rules []fwEvalRule
	var origins []fwRuleOrigin
	for _, f := range firewalls.Data {
		fw, ok := f.(*mqlGcpProjectComputeServiceFirewall)
		if !ok {
			continue
		}
		in, err := vpcFirewallInputFromResource(fw)
		if err != nil {
			return nil, nil, err
		}
		r, ok := vpcFirewallEvalRule(in, t, base+len(origins))
		if !ok {
			continue
		}
		origins = append(origins, fwRuleOrigin{resource: fw})
		rules = append(rules, r)
	}
	return rules, origins, nil
}

// vpcFirewallInputFromResource reads a VPC firewall rule from its MQL resource.
func vpcFirewallInputFromResource(fw *mqlGcpProjectComputeServiceFirewall) (vpcFirewallInput, error) {
	in := vpcFirewallInput{network: fw.cacheNetworkUrl}
	if v := fw.GetDirection(); v.Error != nil {
		return in, v.Error
	} else {
		in.direction = v.Data
	}
	if v := fw.GetDisabled(); v.Error != nil {
		return in, v.Error
	} else {
		in.disabled = v.Data
	}
	if v := fw.GetPriority(); v.Error != nil {
		return in, v.Error
	} else {
		in.priority = v.Data
	}
	if v := fw.GetSourceRanges(); v.Error != nil {
		return in, v.Error
	} else {
		in.sources = anyStrings(v.Data)
	}
	if v := fw.GetDestinationRanges(); v.Error != nil {
		return in, v.Error
	} else {
		in.destinationRanges = anyStrings(v.Data)
	}
	if v := fw.GetTargetTags(); v.Error != nil {
		return in, v.Error
	} else {
		in.targetTags = v.Data
	}
	if v := fw.GetTargetServiceAccounts(); v.Error != nil {
		return in, v.Error
	} else {
		in.targetServiceAccounts = v.Data
	}
	allowed := fw.GetAllowed()
	if allowed.Error != nil {
		return in, allowed.Error
	}
	// A rule carries either allow entries or deny entries, never both.
	in.allow = len(allowed.Data) > 0
	entries := allowed.Data
	if !in.allow {
		denied := fw.GetDenied()
		if denied.Error != nil {
			return in, denied.Error
		}
		entries = denied.Data
	}
	in.layer4 = layer4DictEntries(entries)
	return in, nil
}

// layer4DictEntries reads a VPC firewall rule's allowed or denied dicts
// ({ipProtocol, ports}) one entry at a time. An entry that is not a dict, or
// whose ports cannot be read, becomes an entry with an unreadable port, which
// layer4FromEntries widens on an allow and drops on a deny.
func layer4DictEntries(list []any) []protocolPort {
	res := make([]protocolPort, 0, len(list))
	for _, raw := range list {
		d, ok := raw.(map[string]any)
		if !ok {
			res = append(res, protocolPort{protocol: "", ports: nil})
			continue
		}
		e := protocolPort{}
		e.protocol, _ = d["ipProtocol"].(string)
		if ports, ok := d["ports"].([]any); ok {
			for _, p := range ports {
				s, ok := p.(string)
				if !ok {
					s = "unreadable"
				}
				e.ports = append(e.ports, s)
			}
		} else if d["ports"] != nil {
			e.ports = []string{"unreadable"}
		}
		res = append(res, e)
	}
	return res
}

// anyStrings keeps the strings of a list.
func anyStrings(list []any) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// networkEnforcementOrder reads the networkFirewallPolicyEnforcementOrder of
// a network interface's network. It returns "" when the network cannot be
// read, and the evaluation then tries both orders.
func networkEnforcementOrder(runtime *plugin.Runtime, networkUrl string) string {
	network, err := getNetworkByUrl(networkUrl, runtime)
	if err != nil || network == nil {
		log.Debug().Str("network", networkUrl).Err(err).Msg("could not read the network firewall policy enforcement order")
		return ""
	}
	order := network.GetNetworkFirewallPolicyEnforcementOrder()
	if order.Error != nil {
		return ""
	}
	if order.Data == "" {
		// Compute's default.
		return "AFTER_CLASSIC_FIREWALL"
	}
	return order.Data
}

// fwOutcomeData turns an outcome into a bool, or null when it is unknown.
func fwOutcomeData(o fwOutcome) *llx.RawData {
	if !o.known {
		return llx.NilData
	}
	return llx.BoolData(o.value)
}

func (g *mqlGcpProjectComputeServiceInstance) exposure() (*mqlGcpProjectComputeServiceInstanceExposure, error) {
	id := g.GetId()
	if id.Error != nil {
		return nil, id.Error
	}
	name := g.GetName()
	if name.Error != nil {
		return nil, name.Error
	}
	hasPublicIp := g.GetHasPublicIp()
	if hasPublicIp.Error != nil {
		return nil, hasPublicIp.Error
	}
	projectId := g.GetProjectId()
	if projectId.Error != nil {
		return nil, projectId.Error
	}
	zoneName, region := "", ""
	if zone := g.GetZone(); zone.Error == nil && zone.Data != nil && zone.Data.Name.Error == nil {
		zoneName = zone.Data.Name.Data
		region = regionFromZoneName(zoneName)
	}

	tags := g.GetTags()
	if tags.Error != nil {
		return nil, tags.Error
	}
	serviceAccounts := g.GetServiceAccounts()
	if serviceAccounts.Error != nil {
		return nil, serviceAccounts.Error
	}
	instanceServiceAccounts := map[string]bool{}
	for _, s := range serviceAccounts.Data {
		sa, ok := s.(*mqlGcpProjectComputeServiceServiceaccount)
		if !ok {
			continue
		}
		email := sa.GetEmail()
		if email.Error != nil {
			return nil, email.Error
		}
		if email.Data != "" {
			instanceServiceAccounts[email.Data] = true
		}
	}
	instanceTags := anyStringSet(tags.Data)

	nics := g.GetNics()
	if nics.Error != nil {
		return nil, nics.Error
	}

	var allowOutcomes, reachOutcomes []fwOutcome
	openFirewalls, openPolicyRules := []any{}, []any{}
	seen := map[any]bool{}
	for _, n := range nics.Data {
		nic, ok := n.(*mqlGcpProjectComputeServiceInstanceNetworkInterface)
		if !ok {
			continue
		}
		nicName := nic.GetName()
		if nicName.Error != nil {
			return nil, nicName.Error
		}
		t := fwTarget{
			networkKey:      computeRefKey(nic.cacheNetworkUrl),
			tags:            instanceTags,
			serviceAccounts: instanceServiceAccounts,
		}

		var parts fwChainParts
		var origins []fwRuleOrigin
		fallback := false
		resp, err := instanceEffectiveFirewalls(g.MqlRuntime, projectId.Data, zoneName, name.Data, nicName.Data)
		if err == nil {
			parts, origins = effectiveChainParts(resp, t, region)
		} else {
			// Without compute.instances.getEffectiveFirewalls, read what the
			// network's project lists instead.
			log.Debug().Str("instance", name.Data).Str("nic", nicName.Data).Err(err).
				Msg("could not read effective firewalls, evaluating the network's firewall rules and policies")
			parts, origins, err = fallbackChainParts(g.MqlRuntime, nic.cacheNetworkUrl, region, t)
			if err != nil {
				return nil, err
			}
			fallback = true
		}
		if len(parts.network) > 0 {
			parts.enforcementOrder = networkEnforcementOrder(g.MqlRuntime, nic.cacheNetworkUrl)
		}

		hasV4, hasV6 := nic.externalAddressFamilies()
		res := evaluateNicFirewalls(parts, hasV4, hasV6)
		if fallback {
			res.allowsIngress = fallbackOutcome(res.allowsIngress)
			// An interface without an external address is not reachable,
			// whatever the firewalls say.
			if hasV4 || hasV6 {
				res.reachable = fallbackOutcome(res.reachable)
			}
		}
		allowOutcomes = append(allowOutcomes, res.allowsIngress)
		reachOutcomes = append(reachOutcomes, res.reachable)

		for _, ref := range res.refs {
			o := origins[ref]
			switch {
			case o.resource != nil:
				if seen[o.resource] {
					continue
				}
				seen[o.resource] = true
				if _, isFirewall := o.resource.(*mqlGcpProjectComputeServiceFirewall); isFirewall {
					openFirewalls = append(openFirewalls, o.resource)
				} else {
					openPolicyRules = append(openPolicyRules, o.resource)
				}
			case o.firewall != nil:
				fw, err := newMqlComputeFirewall(g.MqlRuntime, firewallProject(o.firewall.Network, projectId.Data), o.firewall)
				if err != nil {
					return nil, err
				}
				if !seen[fw] {
					seen[fw] = true
					openFirewalls = append(openFirewalls, fw)
				}
			case o.policyRule != nil:
				rules, err := mqlFirewallPolicyRules(g.MqlRuntime, o.policyRuleIdPrefix, []*compute.FirewallPolicyRule{o.policyRule})
				if err != nil {
					return nil, err
				}
				for _, r := range rules {
					if !seen[r] {
						seen[r] = true
						openPolicyRules = append(openPolicyRules, r)
					}
				}
			}
		}
	}

	firewallAllowsIngress := combineOutcomes(allowOutcomes)
	internetReachable := fwOutcome{known: true}
	if hasPublicIp.Data {
		internetReachable = combineOutcomes(reachOutcomes)
	}

	res, err := CreateResource(g.MqlRuntime, "gcp.project.computeService.instance.exposure", map[string]*llx.RawData{
		"__id":                   llx.StringData("gcp.project.computeService.instance/" + id.Data + "/exposure"),
		"internetReachable":      fwOutcomeData(internetReachable),
		"hasPublicIp":            llx.BoolData(hasPublicIp.Data),
		"firewallAllowsIngress":  fwOutcomeData(firewallAllowsIngress),
		"openIngressFirewalls":   llx.ArrayData(openFirewalls, types.Resource("gcp.project.computeService.firewall")),
		"openIngressPolicyRules": llx.ArrayData(openPolicyRules, types.Resource("gcp.project.computeService.firewallPolicy.rule")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectComputeServiceInstanceExposure), nil
}

// internetReachable reports whether the Cloud SQL instance is reachable from the
// internet: it has a public IP and authorized networks that admit the internet
// (see sqlAuthorizedNetworksOpen). Reuses the existing publicIpEnabled and hasOpenAuthorizedNetworks
// signals.
func (g *mqlGcpProjectSqlServiceInstance) internetReachable() (bool, error) {
	public := g.GetPublicIpEnabled()
	if public.Error != nil {
		return false, public.Error
	}
	if !public.Data {
		return false, nil
	}
	settings := g.GetSettings()
	if settings.Error != nil {
		return false, settings.Error
	}
	if settings.Data == nil {
		return false, nil
	}
	ipConfig := settings.Data.GetIpConfiguration()
	if ipConfig.Error != nil {
		return false, ipConfig.Error
	}
	if ipConfig.Data == nil {
		return false, nil
	}
	open := ipConfig.Data.GetHasOpenAuthorizedNetworks()
	if open.Error != nil {
		return false, open.Error
	}
	return open.Data, nil
}

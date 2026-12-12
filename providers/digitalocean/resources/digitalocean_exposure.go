// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/digitalocean/godo"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

// doAddressOptions reads source addresses the way DigitalOcean writes them: the
// bare unspecified addresses "0.0.0.0" and "::" are wildcards, as DigitalOcean
// accepts them as "any source".
var doAddressOptions = netx.ParseOptions{UnspecifiedIsAny: true}

// parseSourceAddresses reads a list of source addresses. An entry that does
// not parse makes the list admit every address, so a value this provider
// cannot read never reads as restricted.
func parseSourceAddresses(addresses []string) netx.AddressSet {
	set, unparsed := netx.ParseAddressSet(addresses, doAddressOptions)
	if len(unparsed) > 0 {
		set, _ = netx.ParseAddressSet([]string{"0.0.0.0/0", "::/0"}, doAddressOptions)
	}
	return set
}

// addressesCoverInternet reports whether a list of source addresses, taken
// together, admits a large part of the internet in either address family:
// 0.0.0.0/0, ::/0, or ranges that add up to the same thing, such as 0.0.0.0/1
// plus 128.0.0.0/1 (see netx.AdmitsInternet). Split ranges matter because
// DigitalOcean rejects a /0 mask on some resources (database trusted sources)
// but accepts the halves.
//
// Entries may carry the "cidr:" or "ip:" prefix that load balancer firewall
// rules use. An entry that does not parse counts as open. An empty list admits
// nothing; callers decide what an empty list means for their resource.
func addressesCoverInternet(addresses []string) bool {
	return parseSourceAddresses(addresses).AdmitsInternet()
}

// stringEntries returns the string elements of a list, skipping any other
// type.
func stringEntries(list []any) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// databaseRuleOpensToInternet reports whether a single managed-database
// trusted-source rule admits traffic from any address. Only ip_addr rules can
// reference a CIDR; droplet/k8s/tag/app rules scope to specific resources and
// never open the cluster to the whole internet.
func databaseRuleOpensToInternet(ruleType, value string) bool {
	if ruleType != "ip_addr" {
		return false
	}
	return addressesCoverInternet([]string{value})
}

// databaseTrustedSourcesAllowAny inspects a managed database's trusted-source
// (firewall) rules and reports whether the public endpoint is open to any
// address. When no rules are configured at all DigitalOcean leaves the public
// connection endpoint reachable from every address, so an empty rule set also
// counts as open. The ip_addr rules are evaluated together, since the API
// rejects a /0 mask but accepts ranges that add up to the whole internet.
func databaseTrustedSourcesAllowAny(rules []any) bool {
	if len(rules) == 0 {
		return true
	}
	var addresses []string
	for _, r := range rules {
		rule, ok := r.(map[string]any)
		if !ok {
			continue
		}
		ruleType, _ := rule["type"].(string)
		value, _ := rule["value"].(string)
		if ruleType == "ip_addr" {
			addresses = append(addresses, value)
		}
	}
	return len(addresses) > 0 && addressesCoverInternet(addresses)
}

// loadBalancerFirewallAllowsAny reports whether a load balancer's source
// firewall admits traffic from the internet. The firewall is an allow list and
// a deny list of sources written as "cidr:<range>" or "ip:<address>". An empty
// allow list permits every source; a non-empty one permits only its entries.
// A source on both lists is denied, so the deny list is subtracted from what
// the allow list permits before asking whether the rest admits the internet
// (see addressesCoverInternet).
func loadBalancerFirewallAllowsAny(allow, deny []any) bool {
	allowed := parseSourceAddresses([]string{"0.0.0.0/0", "::/0"})
	if len(allow) > 0 {
		allowed = parseSourceAddresses(stringEntries(allow))
	}
	denied, _ := netx.ParseAddressSet(strictDenyEntries(deny), netx.ParseOptions{})
	return allowed.Subtract(denied).AdmitsInternet()
}

// strictDenyEntries keeps the deny entries whose meaning is unambiguous: an
// "ip:" single address, or a "cidr:" prefix with no host bits set. Anything
// else is dropped, never read wider than written. Reading an allow entry wide
// errs toward reporting the load balancer exposed, but reading a deny entry
// wide errs toward reporting it closed: a bare "0.0.0.0" read as a wildcard,
// "cidr:10.1.2.3/0" masked to a /0, or an IPv4-mapped prefix unmapped to IPv4
// would each subtract more than DigitalOcean denies.
func strictDenyEntries(deny []any) []string {
	out := []string{}
	for _, entry := range stringEntries(deny) {
		label, value, ok := strings.Cut(strings.TrimSpace(entry), ":")
		if !ok {
			continue
		}
		var strict string
		switch strings.ToLower(label) {
		case "ip":
			strict, ok = strictAddr(value)
		case "cidr":
			strict, ok = strictPrefix(value)
		default:
			ok = false
		}
		if ok {
			out = append(out, strict)
		}
	}
	return out
}

// strictDenySources keeps the cloud-firewall deny sources whose meaning is
// unambiguous, for the reasons strictDenyEntries gives: a single address, or a
// prefix with no host bits set, never IPv4-mapped. A bare "0.0.0.0" stays the
// one address it names.
func strictDenySources(addresses []string) []string {
	out := []string{}
	for _, entry := range addresses {
		var strict string
		var ok bool
		if strings.Contains(entry, "/") {
			strict, ok = strictPrefix(entry)
		} else {
			strict, ok = strictAddr(entry)
		}
		if ok {
			out = append(out, strict)
		}
	}
	return out
}

// strictAddr reads a single address with no zone that is not IPv4-mapped.
func strictAddr(value string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return "", false
	}
	return a.String(), true
}

// strictPrefix reads a prefix with no host bits set that is not IPv4-mapped.
func strictPrefix(value string) (string, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err != nil || p != p.Masked() || p.Addr().Is4In6() {
		return "", false
	}
	return p.String(), true
}

// ingressRuleView is the part of a cloud-firewall ingress rule that decides
// whether it admits the internet.
type ingressRuleView struct {
	protocol  string
	ports     string
	action    string
	addresses []string
}

// ingressRulesOpenAfterDeny reports, for each ingress rule of the firewalls
// attached to one droplet, whether it admits traffic from the internet once
// deny rules are applied. DigitalOcean evaluates deny rules before allow rules,
// across every firewall on the droplet, so a deny on one firewall overrides an
// allow on another.
//
// A rule is open when it is an allow rule open to the internet
// (openToInternet) and what is left of its sources, after subtracting the
// sources of every deny rule that covers it, still admits the internet. A deny
// rule covers an allow rule when the protocols match and the deny port range
// contains the whole allow range. A deny over part of the range leaves the rest
// of the ports open, so the allow rule stays open. Deny sources are read
// strictly (strictDenySources): an entry this provider cannot read exactly is
// not subtracted, which errs toward reporting the droplet exposed.
func ingressRulesOpenAfterDeny(rules []ingressRuleView) []bool {
	out := make([]bool, len(rules))
	for i, rule := range rules {
		if !openToInternet(godo.FirewallRuleAction(rule.action), rule.addresses) {
			continue
		}
		allowed := parseSourceAddresses(rule.addresses)
		for _, deny := range rules {
			if !strings.EqualFold(deny.action, string(godo.FirewallRuleActionDeny)) || !denyCoversPorts(deny, rule) {
				continue
			}
			denied, _ := netx.ParseAddressSet(strictDenySources(deny.addresses), netx.ParseOptions{})
			allowed = allowed.Subtract(denied)
		}
		out[i] = allowed.AdmitsInternet()
	}
	return out
}

// denyCoversPorts reports whether a deny rule applies to every port of an
// allow rule: the same protocol, and a port range that contains the allow
// rule's range. A port value that does not parse covers nothing.
func denyCoversPorts(deny, allow ingressRuleView) bool {
	if !strings.EqualFold(strings.TrimSpace(deny.protocol), strings.TrimSpace(allow.protocol)) {
		return false
	}
	denyLo, denyHi, ok := portSpan(deny.ports)
	if !ok {
		return false
	}
	allowLo, allowHi, ok := portSpan(allow.ports)
	if !ok {
		return false
	}
	return denyLo <= allowLo && allowHi <= denyHi
}

// portSpan reads a cloud-firewall port value: a single port ("22"), an
// inclusive range ("8000-9000"), or every port, written "0", "all", or left
// empty as icmp rules do.
func portSpan(ports string) (lo, hi int, ok bool) {
	s := strings.ToLower(strings.TrimSpace(ports))
	switch s {
	case "", "0", "all":
		return 1, 65535, true
	}
	first, last, found := strings.Cut(s, "-")
	if !found {
		last = first
	}
	lo, err := strconv.Atoi(strings.TrimSpace(first))
	if err != nil {
		return 0, 0, false
	}
	hi, err = strconv.Atoi(strings.TrimSpace(last))
	if err != nil || lo < 1 || hi > 65535 || hi < lo {
		return 0, 0, false
	}
	return lo, hi, true
}

// exposure breaks down whether the droplet is reachable from the internet: a
// public IP combined with firewall ingress that admits any address, after the
// deny rules of every attached firewall are applied (ingressRulesOpenAfterDeny).
// A droplet with no firewall attached is fully open, so missingFirewall counts
// as admitting ingress.
func (d *mqlDigitaloceanDroplet) exposure() (*mqlDigitaloceanNetworkExposure, error) {
	id := d.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	ipv4 := d.GetPublicIpv4()
	if ipv4.Error != nil {
		return nil, ipv4.Error
	}
	ipv6 := d.GetPublicIpv6()
	if ipv6.Error != nil {
		return nil, ipv6.Error
	}
	hasPublicIp := ipv4.Data != "" || ipv6.Data != ""

	missingFirewall := d.GetMissingFirewall()
	if missingFirewall.Error != nil {
		return nil, missingFirewall.Error
	}

	firewalls := d.GetFirewalls()
	if firewalls.Error != nil {
		return nil, firewalls.Error
	}
	var rules []*mqlDigitaloceanFirewallIngressRule
	var views []ingressRuleView
	for _, f := range firewalls.Data {
		fw, ok := f.(*mqlDigitaloceanFirewall)
		if !ok {
			continue
		}
		ingress := fw.GetIngressRules()
		if ingress.Error != nil {
			return nil, ingress.Error
		}
		for _, r := range ingress.Data {
			rule, ok := r.(*mqlDigitaloceanFirewallIngressRule)
			if !ok {
				continue
			}
			rules = append(rules, rule)
			views = append(views, ingressRuleView{
				protocol:  rule.Protocol.Data,
				ports:     rule.Ports.Data,
				action:    rule.Action.Data,
				addresses: stringEntries(rule.SourceAddresses.Data),
			})
		}
	}
	openRules := []any{}
	for i, open := range ingressRulesOpenAfterDeny(views) {
		if open {
			openRules = append(openRules, rules[i])
		}
	}

	firewallAllowsIngress := missingFirewall.Data || len(openRules) > 0
	internetReachable := hasPublicIp && firewallAllowsIngress

	res, err := CreateResource(d.MqlRuntime, "digitalocean.network.exposure", map[string]*llx.RawData{
		"__id":                  llx.StringData(fmt.Sprintf("digitalocean.droplet/%d/exposure", id.Data)),
		"internetReachable":     llx.BoolData(internetReachable),
		"hasPublicIp":           llx.BoolData(hasPublicIp),
		"firewallAllowsIngress": llx.BoolData(firewallAllowsIngress),
		"openIngressRules":      llx.ArrayData(openRules, types.Resource("digitalocean.firewall.ingressRule")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanNetworkExposure), nil
}

// internetReachable reports whether a managed database cluster is reachable
// from the internet: it has a public connection endpoint and its trusted-source
// firewall rules admit any address (or no rules are configured, which leaves
// the public endpoint open to every address). Managed databases use an
// authorized-networks model rather than droplet-style cloud firewalls, so this
// is a single predicate rather than the full network.exposure breakdown.
func (d *mqlDigitaloceanDatabase) internetReachable() (bool, error) {
	host := d.GetConnectionHost()
	if host.Error != nil {
		return false, host.Error
	}
	// No public connection endpoint means the cluster is private-only.
	if host.Data == "" {
		return false, nil
	}

	rules := d.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}

	return databaseTrustedSourcesAllowAny(rules.Data), nil
}

// exposure breaks down whether a load balancer is reachable from the internet:
// an EXTERNAL (internet-facing) load balancer has a public IP, and its source
// firewall admits traffic from any address (an empty allow list, or an allow
// entry that is itself an any-address CIDR). INTERNAL load balancers serve
// VPC-only traffic and are not internet-reachable.
func (l *mqlDigitaloceanLoadBalancer) exposure() (*mqlDigitaloceanNetworkExposure, error) {
	id := l.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	network := l.GetNetwork()
	if network.Error != nil {
		return nil, network.Error
	}

	ipv4 := l.GetIp()
	if ipv4.Error != nil {
		return nil, ipv4.Error
	}
	ipv6 := l.GetIpv6()
	if ipv6.Error != nil {
		return nil, ipv6.Error
	}
	// An INTERNAL load balancer is VPC-only; treat its address as non-public
	// even though the API may still report an IP.
	internalOnly := strings.EqualFold(network.Data, "INTERNAL")
	hasPublicIp := !internalOnly && (ipv4.Data != "" || ipv6.Data != "")

	allow := l.GetFirewallAllow()
	if allow.Error != nil {
		return nil, allow.Error
	}
	deny := l.GetFirewallDeny()
	if deny.Error != nil {
		return nil, deny.Error
	}
	firewallAllowsIngress := loadBalancerFirewallAllowsAny(allow.Data, deny.Data)

	internetReachable := hasPublicIp && firewallAllowsIngress

	res, err := CreateResource(l.MqlRuntime, "digitalocean.network.exposure", map[string]*llx.RawData{
		"__id":                  llx.StringData(fmt.Sprintf("digitalocean.loadBalancer/%s/exposure", id.Data)),
		"internetReachable":     llx.BoolData(internetReachable),
		"hasPublicIp":           llx.BoolData(hasPublicIp),
		"firewallAllowsIngress": llx.BoolData(firewallAllowsIngress),
		// openIngressRules are droplet cloud-firewall rules; load balancers use
		// a source allow/deny list instead, so this is always empty for them.
		"openIngressRules": llx.ArrayData([]any{}, types.Resource("digitalocean.firewall.ingressRule")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanNetworkExposure), nil
}

// exposure breaks down whether the cluster's API server is reachable from the
// internet. A managed control plane is published on a public endpoint, so it
// answers every address unless the control-plane firewall is enabled and its
// allowed source addresses exclude the internet. An unset firewall flag counts
// as "no firewall", which reports the cluster as reachable rather than quietly
// clearing it on missing data.
func (c *mqlDigitaloceanKubernetesCluster) exposure() (*mqlDigitaloceanNetworkExposure, error) {
	id := c.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	endpoint := c.GetEndpoint()
	if endpoint.Error != nil {
		return nil, endpoint.Error
	}
	ipv4 := c.GetIpv4()
	if ipv4.Error != nil {
		return nil, ipv4.Error
	}
	hasPublicIp := endpoint.Data != "" || ipv4.Data != ""

	firewallEnabled := c.GetControlPlaneFirewallEnabled()
	if firewallEnabled.Error != nil {
		return nil, firewallEnabled.Error
	}
	allowed := c.GetControlPlaneFirewallAllowedAddresses()
	if allowed.Error != nil {
		return nil, allowed.Error
	}

	firewallAllowsIngress := !firewallEnabled.Data || anyAddressInList(allowed.Data)
	internetReachable := hasPublicIp && firewallAllowsIngress

	res, err := CreateResource(c.MqlRuntime, "digitalocean.network.exposure", map[string]*llx.RawData{
		"__id":                  llx.StringData("digitalocean.kubernetes.cluster/" + id.Data + "/exposure"),
		"internetReachable":     llx.BoolData(internetReachable),
		"hasPublicIp":           llx.BoolData(hasPublicIp),
		"firewallAllowsIngress": llx.BoolData(firewallAllowsIngress),
		// The control-plane firewall is a source address list rather than a set
		// of cloud-firewall rules, so there are no ingress rules to report.
		"openIngressRules": llx.ArrayData([]any{}, types.Resource("digitalocean.firewall.ingressRule")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanNetworkExposure), nil
}

// anyAddressInList reports whether a list of source CIDRs admits every address.
func anyAddressInList(addresses []any) bool {
	return addressesCoverInternet(stringEntries(addresses))
}

// spacesPolicyGrantsWildcard reports whether a parsed bucket policy has an Allow
// statement naming the wildcard principal. The policy arrives as decoded JSON,
// so every step uses the comma-ok form: an unparseable policy is stored as a
// plain string, and a hand-written document can put any shape in any field.
func spacesPolicyGrantsWildcard(policy any) bool {
	doc, ok := policy.(map[string]any)
	if !ok {
		return false
	}
	for _, statement := range asSlice(doc["Statement"]) {
		s, ok := statement.(map[string]any)
		if !ok {
			continue
		}
		effect, _ := s["Effect"].(string)
		if !strings.EqualFold(effect, "Allow") {
			continue
		}
		if principalIsWildcard(s["Principal"]) {
			return true
		}
	}
	return false
}

// principalIsWildcard reports whether a policy principal names "*". A principal
// is either the bare string "*" or a map keyed by principal type, whose values
// are a single string or a list of them.
func principalIsWildcard(principal any) bool {
	switch p := principal.(type) {
	case string:
		return p == "*"
	case map[string]any:
		for _, v := range p {
			for _, entry := range asSlice(v) {
				if s, ok := entry.(string); ok && s == "*" {
					return true
				}
			}
		}
	}
	return false
}

// asSlice normalizes a JSON field that may hold either a single value or a list
// into a list, so callers can iterate it either way.
func asSlice(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	default:
		return []any{v}
	}
}

// hasWildcardPolicy reports whether the bucket policy allows the wildcard
// principal, which grants the action to every requester.
func (b *mqlDigitaloceanSpacesBucket) hasWildcardPolicy() (bool, error) {
	policy := b.GetPolicy()
	if policy.Error != nil {
		return false, policy.Error
	}
	// A policy that was never read is not a policy that grants nothing.
	if !b.policyRead {
		b.HasWildcardPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return spacesPolicyGrantsWildcard(policy.Data), nil
}

// isPublic reports whether the bucket's contents are reachable by anyone on the
// internet: a public ACL grant or a wildcard bucket policy, with public access
// not blocked.
//
// The authenticated-users grant counts as public because it covers every
// account on the platform rather than only this one. publicAccessBlocked is
// only true when all four block-public-access settings are on, so a bucket with
// a public grant and partial blocking is reported as public rather than
// silently cleared. On DigitalOcean that field is null, because Spaces has no
// block-public-access control at all, and a control that does not exist
// cannot clear a public grant either: the verdict rests on the ACL and the
// policy.
func (b *mqlDigitaloceanSpacesBucket) isPublic() (bool, error) {
	blocked := b.GetPublicAccessBlocked()
	if blocked.Error != nil {
		return false, blocked.Error
	}
	if blocked.State&plugin.StateIsNull == 0 && blocked.Data {
		return false, nil
	}

	publicRead := b.GetPublicReadAcl()
	if publicRead.Error != nil {
		return false, publicRead.Error
	}
	publicWrite := b.GetPublicWriteAcl()
	if publicWrite.Error != nil {
		return false, publicWrite.Error
	}
	authenticatedRead := b.GetAuthenticatedReadAcl()
	if authenticatedRead.Error != nil {
		return false, authenticatedRead.Error
	}
	wildcardPolicy := b.GetHasWildcardPolicy()
	if wildcardPolicy.Error != nil {
		return false, wildcardPolicy.Error
	}

	// Any grant that was actually read and is public settles it, whatever else
	// could not be read.
	signals := []*plugin.TValue[bool]{publicRead, publicWrite, authenticatedRead, wildcardPolicy}
	unknown := false
	for _, s := range signals {
		if s.State&plugin.StateIsNull != 0 {
			unknown = true
			continue
		}
		if s.Data {
			return true, nil
		}
	}

	// Nothing read said public, but something was not read. Reporting false
	// here would clear the bucket on the strength of an answer nobody gave.
	if unknown {
		b.IsPublic.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return false, nil
}

// isPublic reports whether anyone on the internet can invoke the action: it is
// published as a web endpoint and does not require an API key.
func (a *mqlDigitaloceanFunctionAction) isPublic() (bool, error) {
	webExported := a.GetWebExported()
	if webExported.Error != nil {
		return false, webExported.Error
	}
	requiresApiKey := a.GetRequiresApiKey()
	if requiresApiKey.Error != nil {
		return false, requiresApiKey.Error
	}
	return webExported.Data && !requiresApiKey.Data, nil
}

// isPublic reports whether the agent's deployment answers anyone on the
// internet. DigitalOcean spells the visibility either as a bare "public" or as
// a "VISIBILITY_PUBLIC" enum name depending on the endpoint, so the check looks
// for the word rather than matching one spelling.
func (a *mqlDigitaloceanGradientaiAgent) isPublic() (bool, error) {
	visibility := a.GetDeploymentVisibility()
	if visibility.Error != nil {
		return false, visibility.Error
	}
	return strings.Contains(strings.ToLower(visibility.Data), "public"), nil
}

// publiclyRoutedComponents are the app spec component lists App Platform serves
// over HTTP. Workers and jobs run without a public route.
var publiclyRoutedComponents = []string{"services", "staticSites", "functions"}

// isPublic reports whether the app serves traffic to the internet: it has a
// live URL or a default ingress hostname, and its spec declares at least one
// publicly routed component.
func (a *mqlDigitaloceanApp) isPublic() (bool, error) {
	liveUrl := a.GetLiveUrl()
	if liveUrl.Error != nil {
		return false, liveUrl.Error
	}
	defaultIngress := a.GetDefaultIngress()
	if defaultIngress.Error != nil {
		return false, defaultIngress.Error
	}
	if liveUrl.Data == "" && defaultIngress.Data == "" {
		return false, nil
	}

	spec := a.GetSpec()
	if spec.Error != nil {
		return false, spec.Error
	}
	s, ok := spec.Data.(map[string]any)
	if !ok {
		return false, nil
	}
	for _, key := range publiclyRoutedComponents {
		if len(asSlice(s[key])) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// openIngressRules lists this firewall's ingress rules that admit traffic from
// any address once this firewall's own deny rules are applied
// (ingressRulesOpenAfterDeny). Deny rules on other firewalls attached to the
// same droplet are not considered; a droplet's exposure applies them.
func (f *mqlDigitaloceanFirewall) openIngressRules() ([]any, error) {
	ingress := f.GetIngressRules()
	if ingress.Error != nil {
		return nil, ingress.Error
	}
	var rules []*mqlDigitaloceanFirewallIngressRule
	var views []ingressRuleView
	for _, r := range ingress.Data {
		rule, ok := r.(*mqlDigitaloceanFirewallIngressRule)
		if !ok {
			continue
		}
		rules = append(rules, rule)
		views = append(views, ingressRuleView{
			protocol:  rule.Protocol.Data,
			ports:     rule.Ports.Data,
			action:    rule.Action.Data,
			addresses: stringEntries(rule.SourceAddresses.Data),
		})
	}
	open := []any{}
	for i, isOpen := range ingressRulesOpenAfterDeny(views) {
		if isOpen {
			open = append(open, rules[i])
		}
	}
	return open, nil
}

// isPublic reports whether any function in the namespace can be invoked by
// anyone on the internet (see the function's own isPublic).
func (n *mqlDigitaloceanFunctionNamespace) isPublic() (bool, error) {
	functions := n.GetFunctions()
	if functions.Error != nil {
		return false, functions.Error
	}
	for _, f := range functions.Data {
		action, ok := f.(*mqlDigitaloceanFunctionAction)
		if !ok {
			continue
		}
		public := action.GetIsPublic()
		if public.Error != nil {
			return false, public.Error
		}
		if public.Data {
			return true, nil
		}
	}
	return false, nil
}

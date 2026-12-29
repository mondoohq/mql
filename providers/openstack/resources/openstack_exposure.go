// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/netip"
	"net/url"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

// --- security-group source classification ---

// includesPublicSource reports whether the rule's source reaches the public
// internet: a remote CIDR that admits the internet as netx judges it, a remote
// address group whose members together do, or an unscoped rule (no remote IP
// prefix, group, or address group) which Neutron treats as any source.
// Direction-agnostic, so it also classifies egress destinations.
func (r *mqlOpenstackSecurityGroupRule) includesPublicSource() (bool, error) {
	if prefix := r.RemoteIpPrefix.Data; prefix != "" {
		return netx.CoversInternet(prefix), nil
	}

	// An address group carries the addresses in its own right, so the rule is
	// only as public as the group's members.
	if r.cacheRemoteAddressGroupID != "" {
		group := r.GetRemoteAddressGroup()
		if group.Error != nil {
			return false, group.Error
		}
		if group.Data == nil {
			// The group could not be resolved (no address-groups extension, or
			// it is not readable), so there is nothing to judge it on.
			return false, nil
		}
		public := group.Data.GetContainsPublicAddress()
		if public.Error != nil {
			return false, public.Error
		}
		return public.Data, nil
	}

	// A rule scoped to a remote security group reaches only that group's
	// members; one scoped to nothing at all matches any source.
	return r.cacheRemoteGroupID == "", nil
}

// allowsPublicIngress reports whether the security group's ingress rules open
// some port to the internet, judged per port across the group's rules
// (openRulesByPort).
func (r *mqlOpenstackSecurityGroup) allowsPublicIngress() (bool, error) {
	open, err := openIngressRulesOf([]*mqlOpenstackSecurityGroup{r})
	if err != nil {
		return false, err
	}
	return len(open) > 0, nil
}

// internetReachable reports whether the security group opens some port to the
// internet (allowsPublicIngress) on a port that is reachable from it: one with
// a floating IP, or one on an external network.
func (r *mqlOpenstackSecurityGroup) internetReachable() (bool, error) {
	open := r.GetAllowsPublicIngress()
	if open.Error != nil {
		return false, open.Error
	}
	if !open.Data {
		return false, nil
	}

	ports := r.GetPorts()
	if ports.Error != nil {
		return false, ports.Error
	}
	portIDs := make(map[string]struct{}, len(ports.Data))
	for _, raw := range ports.Data {
		port, ok := raw.(*mqlOpenstackPort)
		if !ok {
			continue
		}
		portIDs[port.Id.Data] = struct{}{}
		net := port.GetNetwork()
		if net.Error != nil {
			return false, net.Error
		}
		if net.Data == nil {
			continue
		}
		ext := net.Data.GetExternal()
		if ext.Error != nil {
			return false, ext.Error
		}
		if ext.Data {
			return true, nil
		}
	}
	fips, err := floatingIpsForPortIDs(r.MqlRuntime, portIDs)
	if err != nil {
		return false, err
	}
	return len(fips) > 0, nil
}

// openIngressRulesOf returns the ingress rules of the given security groups
// that open some port to the internet. The groups are judged together, as
// Neutron applies every group on a port: a port is open when the rules covering
// it, taken together, admit the internet (openRulesByPort).
func openIngressRulesOf(groups []*mqlOpenstackSecurityGroup) ([]*mqlOpenstackSecurityGroupRule, error) {
	var rules []*mqlOpenstackSecurityGroupRule
	var portRules []portRule
	for _, sg := range groups {
		list := sg.GetRules()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, raw := range list.Data {
			rule, ok := raw.(*mqlOpenstackSecurityGroupRule)
			if !ok || !strings.EqualFold(rule.Direction.Data, "ingress") {
				continue
			}
			sources, err := securityGroupRuleSources(rule)
			if err != nil {
				return nil, err
			}
			rules = append(rules, rule)
			portRules = append(portRules, securityGroupPortRule(rule.Protocol.Data, rule.PortRangeMin.Data, rule.PortRangeMax.Data, sources))
		}
	}
	open := make([]*mqlOpenstackSecurityGroupRule, 0)
	for _, i := range openRulesByPort(portRules) {
		open = append(open, rules[i])
	}
	return open, nil
}

// securityGroupRuleSources returns the address entries a rule admits: its
// remote IP prefix, the members of its remote address group, or, for an
// unscoped rule, every address of its ethertype. A rule scoped to a remote
// security group, or to an address group that cannot be resolved, admits no
// address entry.
func securityGroupRuleSources(r *mqlOpenstackSecurityGroupRule) ([]string, error) {
	if prefix := r.RemoteIpPrefix.Data; prefix != "" {
		return []string{prefix}, nil
	}
	if r.cacheRemoteAddressGroupID != "" {
		group := r.GetRemoteAddressGroup()
		if group.Error != nil {
			return nil, group.Error
		}
		if group.Data == nil {
			return nil, nil
		}
		addresses := group.Data.GetAddresses()
		if addresses.Error != nil {
			return nil, addresses.Error
		}
		res := []string{}
		for _, a := range addresses.Data {
			if s, ok := a.(string); ok {
				res = append(res, s)
			}
		}
		return res, nil
	}
	if r.cacheRemoteGroupID != "" {
		return nil, nil
	}
	switch {
	case strings.EqualFold(r.Ethertype.Data, "IPv4"):
		return []string{"0.0.0.0/0"}, nil
	case strings.EqualFold(r.Ethertype.Data, "IPv6"):
		return []string{"::/0"}, nil
	default:
		return []string{"0.0.0.0/0", "::/0"}, nil
	}
}

// securityGroupPortRule converts a Neutron rule's protocol and port range into
// the shape openRulesByPort reads. An empty protocol matches every protocol,
// a rule without a port range matches every port, and the ICMP fields Neutron
// stores in the port range are type and code, not ports.
func securityGroupPortRule(protocol string, minPort, maxPort int64, sources []string) portRule {
	p := strings.ToLower(strings.TrimSpace(protocol))
	switch p {
	case "6":
		p = "tcp"
	case "17":
		p = "udp"
	case "1":
		p = "icmp"
	}
	rule := portRule{protocol: p, sources: sources}
	switch {
	case p == "" || p == "any":
		rule.anyProtocol, rule.allPorts = true, true
	case p == "icmp" || p == "ipv6-icmp" || p == "icmpv6" || p == "58":
		rule.allPorts = true
	case minPort <= 0 && maxPort <= 0:
		rule.allPorts = true
	default:
		rule.from, rule.to = minPort, max(minPort, maxPort)
	}
	return rule
}

// --- reverse links ---

// floatingIps returns the floating IPs bound to this port.
func (r *mqlOpenstackPort) floatingIps() ([]any, error) {
	return floatingIpsForPortIDs(r.MqlRuntime, map[string]struct{}{r.Id.Data: {}})
}

// ports returns the Neutron ports attached to this server (those whose
// device_id is the server's ID). Filters the project's already-cached port
// list, so it makes no additional API calls.
func (r *mqlOpenstackComputeServer) ports() ([]any, error) {
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetPorts()
	if list.Error != nil {
		return nil, list.Error
	}
	out := make([]any, 0)
	for _, raw := range list.Data {
		port, ok := raw.(*mqlOpenstackPort)
		if !ok {
			continue
		}
		if port.cacheDeviceID == r.Id.Data {
			out = append(out, port)
		}
	}
	return out, nil
}

// floatingIps returns the floating IPs mapped to this server through any of its
// ports.
func (r *mqlOpenstackComputeServer) floatingIps() ([]any, error) {
	ports := r.GetPorts()
	if ports.Error != nil {
		return nil, ports.Error
	}
	portIDs := make(map[string]struct{}, len(ports.Data))
	for _, raw := range ports.Data {
		if port, ok := raw.(*mqlOpenstackPort); ok {
			portIDs[port.Id.Data] = struct{}{}
		}
	}
	return floatingIpsForPortIDs(r.MqlRuntime, portIDs)
}

// floatingIpsForPortIDs returns the floating IPs from the project's floating-IP
// list whose bound port is in the given set.
func floatingIpsForPortIDs(runtime *plugin.Runtime, portIDs map[string]struct{}) ([]any, error) {
	if len(portIDs) == 0 {
		return []any{}, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetFloatingIps()
	if list.Error != nil {
		return nil, list.Error
	}
	out := make([]any, 0)
	for _, raw := range list.Data {
		fip, ok := raw.(*mqlOpenstackFloatingIp)
		if !ok || fip.cachePortID == "" {
			continue
		}
		if _, ok := portIDs[fip.cachePortID]; ok {
			out = append(out, fip)
		}
	}
	return out, nil
}

// --- server exposure ---

// portBypassesSecurityGroups reports whether a port takes traffic that no
// security group filters. Neutron applies neither security groups nor
// anti-spoofing to a port whose port security is disabled. A port that does
// not report the setting (a cloud without the port-security extension) is not
// counted: its security groups still decide.
func portBypassesSecurityGroups(portSecurityEnabled *plugin.TValue[bool]) bool {
	return portSecurityEnabled != nil && portSecurityEnabled.Error == nil &&
		portSecurityEnabled.IsSet() && !portSecurityEnabled.IsNull() && !portSecurityEnabled.Data
}

func (r *mqlOpenstackComputeServer) exposure() (*mqlOpenstackComputeServerExposure, error) {
	fipsVal := r.GetFloatingIps()
	if fipsVal.Error != nil {
		return nil, fipsVal.Error
	}
	floatingIps := fipsVal.Data

	portsVal := r.GetPorts()
	if portsVal.Error != nil {
		return nil, portsVal.Error
	}

	portsWithFloatingIp := map[string]bool{}
	for _, raw := range floatingIps {
		if fip, ok := raw.(*mqlOpenstackFloatingIp); ok {
			portsWithFloatingIp[fip.cachePortID] = true
		}
	}

	onExternalNetwork := false
	unfilteredPublicPort := false
	openIngressRules := []any{}
	seenRules := map[string]struct{}{}
	for _, raw := range portsVal.Data {
		port, ok := raw.(*mqlOpenstackPort)
		if !ok {
			continue
		}
		portOnExternalNetwork := false
		if net := port.GetNetwork(); net.Error == nil && net.Data != nil {
			if ext := net.Data.GetExternal(); ext.Error == nil && ext.Data {
				portOnExternalNetwork = true
				onExternalNetwork = true
			}
		}
		// A public port with port security disabled takes inbound traffic that
		// no security group filters, so it is open whatever its groups say.
		if portBypassesSecurityGroups(port.GetPortSecurityEnabled()) &&
			(portOnExternalNetwork || portsWithFloatingIp[port.Id.Data]) {
			unfilteredPublicPort = true
		}
		sgs := port.GetSecurityGroups()
		if sgs.Error != nil {
			return nil, sgs.Error
		}
		// Every group on a port applies to it, so a port's groups are judged
		// together; groups on different ports are not.
		groups := []*mqlOpenstackSecurityGroup{}
		for _, sgRaw := range sgs.Data {
			if sg, ok := sgRaw.(*mqlOpenstackSecurityGroup); ok {
				groups = append(groups, sg)
			}
		}
		open, err := openIngressRulesOf(groups)
		if err != nil {
			return nil, err
		}
		for _, rule := range open {
			if _, dup := seenRules[rule.Id.Data]; dup {
				continue
			}
			seenRules[rule.Id.Data] = struct{}{}
			openIngressRules = append(openIngressRules, rule)
		}
	}

	publiclyAccessible := len(floatingIps) > 0 || onExternalNetwork
	securityGroupAllowsIngress := len(openIngressRules) > 0 || unfilteredPublicPort
	internetReachable := publiclyAccessible && securityGroupAllowsIngress

	res, err := CreateResource(r.MqlRuntime, "openstack.compute.server.exposure", map[string]*llx.RawData{
		"__id":                       llx.StringData("openstack.compute.server.exposure/" + r.Id.Data),
		"internetReachable":          llx.BoolData(internetReachable),
		"publiclyAccessible":         llx.BoolData(publiclyAccessible),
		"securityGroupAllowsIngress": llx.BoolData(securityGroupAllowsIngress),
		"openIngressRules":           llx.ArrayData(openIngressRules, types.Resource("openstack.securityGroup.rule")),
		"floatingIps":                llx.ArrayData(floatingIps, types.Resource("openstack.floatingIp")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackComputeServerExposure), nil
}

// --- load-balancer exposure ---

// listenerProtocolIsPlaintext reports whether an Octavia listener protocol
// carries traffic without TLS. HTTPS and TERMINATED_HTTPS terminate or pass
// through TLS; everything else (HTTP, TCP, UDP, SCTP, PROMETHEUS) is plaintext.
func listenerProtocolIsPlaintext(protocol string) bool {
	switch strings.ToUpper(strings.TrimSpace(protocol)) {
	case "HTTPS", "TERMINATED_HTTPS":
		return false
	default:
		return true
	}
}

// enforcesTls reports whether every listener on the load balancer uses an
// encrypted protocol.
func (r *mqlOpenstackOctaviaLoadBalancer) enforcesTls() (bool, error) {
	listeners := r.GetListeners()
	if listeners.Error != nil {
		return false, listeners.Error
	}
	for _, raw := range listeners.Data {
		l, ok := raw.(*mqlOpenstackOctaviaListener)
		if !ok {
			continue
		}
		if listenerProtocolIsPlaintext(l.Protocol.Data) {
			return false, nil
		}
	}
	return true, nil
}

// openToWorld reports whether the listener accepts connections from the
// internet: an empty allowedCidrs list (Octavia's allow-all default) or one
// whose entries, taken together, admit the internet (addressesAdmitInternet).
func (r *mqlOpenstackOctaviaListener) openToWorld() (bool, error) {
	cidrs := r.GetAllowedCidrs()
	if cidrs.Error != nil {
		return false, cidrs.Error
	}
	if len(cidrs.Data) == 0 {
		return true, nil
	}
	return addressesAdmitInternet(cidrs.Data), nil
}

func (r *mqlOpenstackOctaviaLoadBalancer) exposure() (*mqlOpenstackOctaviaLoadBalancerExposure, error) {
	publiclyAccessible := false
	if vipNet := r.GetVipNetwork(); vipNet.Error == nil && vipNet.Data != nil {
		if ext := vipNet.Data.GetExternal(); ext.Error == nil && ext.Data {
			publiclyAccessible = true
		}
	}

	floatingIps := []any{}
	if vipPort := r.GetVipPort(); vipPort.Error == nil && vipPort.Data != nil {
		fips := vipPort.Data.GetFloatingIps()
		if fips.Error != nil {
			return nil, fips.Error
		}
		floatingIps = fips.Data
	}
	if len(floatingIps) > 0 {
		publiclyAccessible = true
	}

	openListeners := []any{}
	listeners := r.GetListeners()
	if listeners.Error != nil {
		return nil, listeners.Error
	}
	for _, raw := range listeners.Data {
		l, ok := raw.(*mqlOpenstackOctaviaListener)
		if !ok {
			continue
		}
		open := l.GetOpenToWorld()
		if open.Error != nil {
			return nil, open.Error
		}
		if open.Data {
			openListeners = append(openListeners, l)
		}
	}

	internetReachable := publiclyAccessible && len(openListeners) > 0

	res, err := CreateResource(r.MqlRuntime, "openstack.octavia.loadBalancer.exposure", map[string]*llx.RawData{
		"__id":                 llx.StringData("openstack.octavia.loadBalancer.exposure/" + r.Id.Data),
		"internetReachable":    llx.BoolData(internetReachable),
		"publiclyAccessible":   llx.BoolData(publiclyAccessible),
		"listenersOpenToWorld": llx.ArrayData(openListeners, types.Resource("openstack.octavia.listener")),
		"floatingIps":          llx.ArrayData(floatingIps, types.Resource("openstack.floatingIp")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackOctaviaLoadBalancerExposure), nil
}

// --- Magnum cluster API exposure ---

// carrierGradeNAT is the shared address space of RFC 6598, which is not
// routable on the internet although netip does not count it as private.
var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

// apiAddressHost returns the host of a Magnum api_address
// ("https://203.0.113.10:6443"), or "" when there is none.
func apiAddressHost(apiAddress string) string {
	s := strings.TrimSpace(apiAddress)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// isPublicIP reports whether an address is routable on the internet.
func isPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !carrierGradeNAT.Contains(addr)
}

// clusterAPIFloatingIPAssigned reports whether the cluster's configuration
// gives its API endpoint a floating IP. Behind a master load balancer the
// master_lb_floating_ip_enabled label decides, and Magnum falls back to
// floating_ip_enabled when the label is not set. Without a load balancer the
// endpoint is a master node, which gets a floating IP with floating_ip_enabled.
func clusterAPIFloatingIPAssigned(masterLbEnabled, floatingIPEnabled bool, masterLbFloatingIP *bool) bool {
	if masterLbEnabled && masterLbFloatingIP != nil {
		return *masterLbFloatingIP
	}
	return floatingIPEnabled
}

// clusterAPIPubliclyAccessible reports whether the API endpoint has a public
// edge. It is true when a floating IP is known, or when the API address is a
// public IP. It is false only when no floating IP is known and the API address
// is an IP that is not public. Anything else (no address yet, a host name) is
// nil: unknown, not closed.
func clusterAPIPubliclyAccessible(hasFloatingIP bool, apiAddress string) *bool {
	if hasFloatingIP {
		return new(true)
	}
	addr, err := netip.ParseAddr(apiAddressHost(apiAddress))
	if err != nil {
		return nil
	}
	return new(isPublicIP(addr))
}

// clusterAPIOpenToWorld reports whether the API load balancer accepts
// connections from the internet, as the master_lb_allowed_cidrs label states
// it. An empty list is Magnum's allow-all default. Without a master load
// balancer the label does not apply and the master nodes' security groups
// decide, so the answer is nil. It is also nil when the readable entries do
// not admit the internet but some entry cannot be read.
func clusterAPIOpenToWorld(masterLbEnabled bool, allowedCidrs []string) *bool {
	if !masterLbEnabled {
		return nil
	}
	if len(allowedCidrs) == 0 {
		return new(true)
	}
	set, unparsed := netx.ParseAddressSet(allowedCidrs, netx.ParseOptions{})
	if set.AdmitsInternet() {
		return new(true)
	}
	if len(unparsed) > 0 {
		return nil
	}
	return new(false)
}

// bothTrue is a three-valued AND: false when either side is known false, true
// when both are known true, nil otherwise.
func bothTrue(a, b *bool) *bool {
	if (a != nil && !*a) || (b != nil && !*b) {
		return new(false)
	}
	if a == nil || b == nil {
		return nil
	}
	return new(true)
}

// floatingIpsWithAddress returns the floating IPs from the project's
// floating-IP list whose address is the given one.
func floatingIpsWithAddress(runtime *plugin.Runtime, addr netip.Addr) ([]any, error) {
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetFloatingIps()
	if list.Error != nil {
		return nil, list.Error
	}
	out := make([]any, 0)
	for _, raw := range list.Data {
		fip, ok := raw.(*mqlOpenstackFloatingIp)
		if !ok {
			continue
		}
		if fipAddr, err := netip.ParseAddr(fip.FloatingIpAddress.Data); err == nil && fipAddr.Unmap() == addr.Unmap() {
			out = append(out, fip)
		}
	}
	return out, nil
}

func (r *mqlOpenstackContainerinfraCluster) exposure() (*mqlOpenstackContainerinfraClusterExposure, error) {
	floatingIps := []any{}
	if addr, err := netip.ParseAddr(apiAddressHost(r.ApiAddress.Data)); err == nil {
		fips, err := floatingIpsWithAddress(r.MqlRuntime, addr)
		if err != nil {
			return nil, err
		}
		floatingIps = fips
	}

	allowedCidrs := []string{}
	for _, raw := range r.ApiAllowedCidrs.Data {
		if s, ok := raw.(string); ok {
			allowedCidrs = append(allowedCidrs, s)
		}
	}

	hasFloatingIP := len(floatingIps) > 0 ||
		clusterAPIFloatingIPAssigned(r.MasterLbEnabled.Data, r.FloatingIpEnabled.Data, r.cacheMasterLbFloatingIP)
	publiclyAccessible := clusterAPIPubliclyAccessible(hasFloatingIP, r.ApiAddress.Data)
	openToWorld := clusterAPIOpenToWorld(r.MasterLbEnabled.Data, allowedCidrs)

	res, err := CreateResource(r.MqlRuntime, "openstack.containerinfra.cluster.exposure", map[string]*llx.RawData{
		"__id":               llx.StringData("openstack.containerinfra.cluster.exposure/" + r.Id.Data),
		"internetReachable":  llx.BoolDataPtr(bothTrue(publiclyAccessible, openToWorld)),
		"publiclyAccessible": llx.BoolDataPtr(publiclyAccessible),
		"openToWorld":        llx.BoolDataPtr(openToWorld),
		"floatingIps":        llx.ArrayData(floatingIps, types.Resource("openstack.floatingIp")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackContainerinfraClusterExposure), nil
}

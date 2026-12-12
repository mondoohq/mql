// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/netx"
)

// cidrsAdmitInternet reports whether a list of CIDRs, taken together, admits
// the internet (see netx.AdmitsInternet). Only CIDR entries count; anything
// else, including a bare address, is ignored.
func cidrsAdmitInternet(cidrs []string) bool {
	nets := make([]net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			nets = append(nets, *n)
		}
	}
	return sourcesAdmitInternet(nets)
}

// anyStrings converts a list field's values to strings, skipping non-strings.
func anyStrings(in []any) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// sourcesAdmitInternet reports whether a set of source ranges, taken together,
// admits the internet in either address family, as netx.AdmitsInternet decides
// it.
func sourcesAdmitInternet(nets []net.IPNet) bool {
	entries := make([]string, 0, len(nets))
	for _, n := range nets {
		entries = append(entries, n.String())
	}
	return netx.CoversInternet(entries...)
}

// ruleCoversPort reports whether a security group rule's protocol and port
// range admit traffic of the given protocol to the given port. A rule for
// all protocols covers every port.
func ruleCoversPort(ruleProtocol string, startPort, endPort int64, protocol string, port int64) bool {
	if ruleProtocol == "all" {
		return true
	}
	if !strings.EqualFold(ruleProtocol, protocol) {
		return false
	}
	return startPort <= port && port <= endPort
}

// routesArePublic reports whether a DBaaS service publishes a component on a
// public route. "dynamic" is the default route of a service without private
// networking and resolves to its public address. The second result is false
// when no route is known.
func routesArePublic(routes []string) (bool, bool) {
	if len(routes) == 0 {
		return false, false
	}
	for _, r := range routes {
		if r == "public" || r == "dynamic" {
			return true, true
		}
	}
	return false, true
}

// ---- security group rules ----

func (r *mqlExoscaleSecurityGroupRule) openToInternet() (bool, error) {
	if r.Direction.Data != "ingress" {
		return false, nil
	}
	if r.Network.Data != "" {
		return cidrsAdmitInternet([]string{r.Network.Data}), nil
	}
	peer := r.GetSecurityGroup()
	if peer.Error != nil {
		return false, peer.Error
	}
	if peer.Data == nil {
		return false, nil
	}
	sources := peer.Data.GetExternalSources()
	if sources.Error != nil {
		return false, sources.Error
	}
	return cidrsAdmitInternet(anyStrings(sources.Data)), nil
}

// openIngressRules returns the ingress rules of the given security groups that
// are open to the internet.
func openIngressRules(groups []any) ([]*mqlExoscaleSecurityGroupRule, error) {
	var out []*mqlExoscaleSecurityGroupRule
	for _, g := range groups {
		sg, ok := g.(*mqlExoscaleSecurityGroup)
		if !ok {
			continue
		}
		rules := sg.GetRules()
		if rules.Error != nil {
			return nil, rules.Error
		}
		for _, x := range rules.Data {
			rule, ok := x.(*mqlExoscaleSecurityGroupRule)
			if !ok {
				continue
			}
			open := rule.GetOpenToInternet()
			if open.Error != nil {
				return nil, open.Error
			}
			if open.Data {
				out = append(out, rule)
			}
		}
	}
	return out, nil
}

// ---- compute instances ----

func (r *mqlExoscaleComputeInstance) publicNetworkAccess() (bool, error) {
	if r.PublicIp.Data != "" || r.Ipv6Address.Data != "" {
		return true, nil
	}
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return len(r.cacheElasticIPIDs) > 0, nil
}

func (r *mqlExoscaleComputeInstance) internetReachable() (bool, error) {
	public := r.GetPublicNetworkAccess()
	if public.Error != nil {
		return false, public.Error
	}
	if !public.Data {
		return false, nil
	}
	groups := r.GetSecurityGroups()
	if groups.Error != nil {
		return false, groups.Error
	}
	open, err := openIngressRules(groups.Data)
	if err != nil {
		return false, err
	}
	return len(open) > 0, nil
}

// ---- network load balancers ----

func (r *mqlExoscaleNlb) publicNetworkAccess() (bool, error) {
	return r.Ip.Data != "", nil
}

func (r *mqlExoscaleNlb) internetReachable() (bool, error) {
	if r.Ip.Data == "" {
		return false, nil
	}
	services := r.GetServices()
	if services.Error != nil {
		return false, services.Error
	}
	for _, s := range services.Data {
		svc, ok := s.(*mqlExoscaleNlbService)
		if !ok {
			continue
		}
		groups, err := nlbServiceBackendGroups(svc)
		if err != nil {
			return false, err
		}
		open, err := openIngressRules(groups)
		if err != nil {
			return false, err
		}
		for _, rule := range open {
			if ruleCoversPort(rule.Protocol.Data, rule.StartPort.Data, rule.EndPort.Data, svc.Protocol.Data, svc.TargetPort.Data) {
				return true, nil
			}
		}
	}
	return false, nil
}

// nlbServiceBackendGroups returns the security groups of a service's
// backends: those of its instance pool and of every instance it forwards to,
// which includes the instances its label selector matches. Each group is
// returned once.
func nlbServiceBackendGroups(svc *mqlExoscaleNlbService) ([]any, error) {
	var lists [][]any
	pool := svc.GetInstancePool()
	if pool.Error != nil {
		return nil, pool.Error
	}
	if pool.Data != nil {
		groups := pool.Data.GetSecurityGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		lists = append(lists, groups.Data)
	}
	backends := svc.GetInstances()
	if backends.Error != nil {
		return nil, backends.Error
	}
	for _, b := range backends.Data {
		inst, ok := b.(*mqlExoscaleComputeInstance)
		if !ok {
			continue
		}
		groups := inst.GetSecurityGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		lists = append(lists, groups.Data)
	}
	return uniqueSecurityGroups(lists...), nil
}

// uniqueSecurityGroups concatenates lists of security groups, keeping the
// first occurrence of each id.
func uniqueSecurityGroups(lists ...[]any) []any {
	seen := map[string]bool{}
	out := []any{}
	for _, list := range lists {
		for _, g := range list {
			sg, ok := g.(*mqlExoscaleSecurityGroup)
			if !ok || seen[sg.Id.Data] {
				continue
			}
			seen[sg.Id.Data] = true
			out = append(out, sg)
		}
	}
	return out
}

// ---- SKS clusters ----

func (r *mqlExoscaleSksCluster) publicNetworkAccess() (bool, error) {
	return r.Endpoint.Data != "", nil
}

func (r *mqlExoscaleSksCluster) internetReachable() (bool, error) {
	if r.Endpoint.Data == "" {
		return false, nil
	}
	if r.AllowedNetworks.IsNull() {
		r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return cidrsAdmitInternet(anyStrings(r.AllowedNetworks.Data)), nil
}

// ---- DBaaS services ----

func (r *mqlExoscaleDbaasService) publicNetworkAccess() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	public, known := routesArePublic(r.cacheRoutes)
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return public, nil
}

func (r *mqlExoscaleDbaasService) internetReachable() (bool, error) {
	filter := r.GetIpFilter()
	if filter.Error != nil {
		return false, filter.Error
	}
	if filter.IsNull() || !cidrsAdmitInternet(anyStrings(filter.Data)) {
		if filter.IsNull() {
			r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		}
		return false, nil
	}
	public, known := routesArePublic(r.cacheRoutes)
	if !known {
		r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return public, nil
}

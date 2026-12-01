// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"net"
	"slices"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// cidrsAdmitInternet reports whether a list of CIDRs, taken together, admits
// the internet (see sourcesAdmitInternet). Entries that do not parse are
// ignored.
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
// admits a large part of the internet in either address family.
//
// 0.0.0.0/0 and ::/0 are the common case, but 0.0.0.0/1 plus 128.0.0.0/1,
// 2000::/3, or 256 adjacent /8s admit every internet host just the same, and so
// does a list of many narrow ranges whose union covers most of the address
// space. The verdict therefore depends on the union of the ranges, not on how
// they are written. A family is open when that union, restricted to the space
// internet hosts send from (IPv4 outside 224.0.0.0/3, IPv6 inside 2000::/3),
// either:
//
//   - contains an aligned IPv4 /7 or IPv6 /11, the next size up from the blocks
//     IANA allocates to the regional registries, or
//   - covers at least half of that space, however it is scattered.
//
// Private ranges never qualify on the first test: 10.0.0.0/8 is not a /7, and
// fc00::/7 lies outside 2000::/3. IPv6 ranges longer than /64 are ignored, since
// no realistic number of them adds up to either threshold, and so are IPv4
// ranges written as IPv4-mapped IPv6.
func sourcesAdmitInternet(nets []net.IPNet) bool {
	var spans4, spans6 []addrSpan
	for _, n := range nets {
		span, v4, ok := ipNetSpan(n)
		switch {
		case !ok:
		case v4:
			spans4 = append(spans4, span)
		default:
			spans6 = append(spans6, span)
		}
	}
	return ipv4InternetSpace.admittedBy(spans4) || ipv6InternetSpace.admittedBy(spans6)
}

// addrSpan is an inclusive range of addresses. IPv4 spans hold the 32-bit
// address; IPv6 spans hold the top 64 bits, so one unit is a /64.
type addrSpan struct{ lo, hi uint64 }

// ipNetSpan converts a network to the span it covers and reports its family.
// It reports false for an IPv6 network longer than /64, an IPv4-mapped IPv6
// network, or a malformed mask.
func ipNetSpan(n net.IPNet) (addrSpan, bool, bool) {
	ones, bits := n.Mask.Size()
	switch bits {
	case 32:
		ip := n.IP.Mask(n.Mask).To4()
		if ip == nil {
			return addrSpan{}, false, false
		}
		lo := uint64(ip[0])<<24 | uint64(ip[1])<<16 | uint64(ip[2])<<8 | uint64(ip[3])
		return addrSpan{lo, lo + (uint64(1) << (32 - ones)) - 1}, true, true
	case 128:
		ip := n.IP.Mask(n.Mask)
		if len(ip) != net.IPv6len || n.IP.To4() != nil || ones > 64 {
			return addrSpan{}, false, false
		}
		if ones == 0 {
			return addrSpan{0, ^uint64(0)}, false, true
		}
		var lo uint64
		for _, x := range ip[:8] {
			lo = lo<<8 | uint64(x)
		}
		return addrSpan{lo, lo + (uint64(1) << (64 - ones)) - 1}, false, true
	}
	return addrSpan{}, false, false
}

// mergeSpans returns the union of spans as sorted, disjoint, non-adjacent spans.
func mergeSpans(spans []addrSpan) []addrSpan {
	sorted := slices.Clone(spans)
	slices.SortFunc(sorted, func(a, b addrSpan) int { return cmp.Compare(a.lo, b.lo) })
	out := []addrSpan{}
	for _, sp := range sorted {
		if n := len(out); n > 0 && (sp.lo <= out[n-1].hi || sp.lo-out[n-1].hi == 1) {
			out[n-1].hi = max(out[n-1].hi, sp.hi)
			continue
		}
		out = append(out, sp)
	}
	return out
}

// internetSpace is the part of an address family internet hosts send from, in
// addrSpan units, with the block size whose presence alone counts as open.
type internetSpace struct {
	lo, hi uint64
	block  uint64
}

var (
	// IPv4 outside 224.0.0.0/3 (multicast plus the reserved 240.0.0.0/4); the
	// block is a /7.
	ipv4InternetSpace = internetSpace{lo: 0, hi: 224<<24 - 1, block: 1 << 25}
	// IPv6 2000::/3, the space routed on the internet, in /64 units; the block
	// is a /11.
	ipv6InternetSpace = internetSpace{lo: 0x2000 << 48, hi: 0x3fff_ffff_ffff_ffff, block: 1 << 53}
)

// admittedBy reports whether the union of spans opens this space to the
// internet: it contains an aligned block, or covers at least half the space.
func (s internetSpace) admittedBy(spans []addrSpan) bool {
	var total uint64
	for _, sp := range mergeSpans(spans) {
		lo, hi := max(sp.lo, s.lo), min(sp.hi, s.hi)
		if lo > hi {
			continue
		}
		total += hi - lo + 1
		// s.lo is block-aligned, so the first aligned block at or after lo
		// starts here.
		start := (lo + s.block - 1) / s.block * s.block
		if start <= hi && hi-start >= s.block-1 {
			return true
		}
	}
	return total >= (s.hi-s.lo+1)/2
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
		pool := svc.GetInstancePool()
		if pool.Error != nil {
			return false, pool.Error
		}
		if pool.Data == nil {
			continue
		}
		groups := pool.Data.GetSecurityGroups()
		if groups.Error != nil {
			return false, groups.Error
		}
		open, err := openIngressRules(groups.Data)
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

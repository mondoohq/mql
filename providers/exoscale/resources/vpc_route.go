// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net"
	"strings"

	v3 "github.com/exoscale/egoscale/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	routeKindSubnet  = string(v3.ListRouteEntryKindSubnet)
	routeTargetIP    = "ip"
	routeTargetBlock = "cidr"
)

type mqlExoscaleVpcRouteInternal struct {
	cacheVpc    *mqlExoscaleVpc
	cacheSubnet *mqlExoscaleVpcSubnet
}

func (r *mqlExoscaleVpc) routes() ([]any, error) {
	z, ok, err := zoneByName(r.MqlRuntime, r.cacheZone)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("exoscale.vpc %s: zone %q is not queried by this connection", r.Id.Data, r.cacheZone)
	}
	res, err := conn(r.MqlRuntime).ZoneClient(z).ListVpcRoutes(ctx(), v3.UUID(r.Id.Data))
	if err != nil {
		return nil, classifyError(err, "list-vpc-routes")
	}
	return newRoutes(r.MqlRuntime, r, nil, res.Routes)
}

func (r *mqlExoscaleVpcSubnet) routes() ([]any, error) {
	if r.cacheVpc == nil {
		return []any{}, nil
	}
	z, ok, err := zoneByName(r.MqlRuntime, r.cacheVpc.cacheZone)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("exoscale.vpc.subnet %s: zone %q is not queried by this connection", r.Id.Data, r.cacheVpc.cacheZone)
	}
	res, err := conn(r.MqlRuntime).ZoneClient(z).ListRoutes(ctx(), v3.UUID(r.cacheVpc.Id.Data), v3.UUID(r.Id.Data))
	if err != nil {
		return nil, classifyError(err, "list-routes")
	}
	return newRoutes(r.MqlRuntime, r.cacheVpc, r, res.Routes)
}

// newRoutes creates the route resources. A route both lists return is one
// cached resource; the subnet is recorded from whichever list knew it.
func newRoutes(runtime *plugin.Runtime, vpc *mqlExoscaleVpc, subnet *mqlExoscaleVpcSubnet, routes []v3.ListRouteEntry) ([]any, error) {
	out := make([]any, 0, len(routes))
	for _, rt := range routes {
		created, err := CreateResource(runtime, "exoscale.vpc.route", routeArgs(rt))
		if err != nil {
			return nil, err
		}
		m := created.(*mqlExoscaleVpcRoute)
		if m.cacheVpc == nil {
			m.cacheVpc = vpc
		}
		if m.cacheSubnet == nil && subnet != nil && m.Kind.Data == routeKindSubnet {
			m.cacheSubnet = subnet
		}
		out = append(out, m)
	}
	return out, nil
}

func routeArgs(rt v3.ListRouteEntry) map[string]*llx.RawData {
	typ, _ := splitRouteTarget(rt.Target)
	return map[string]*llx.RawData{
		"__id":           llx.StringData("exoscale.vpc.route/" + string(rt.ID)),
		"id":             llx.StringData(string(rt.ID)),
		"kind":           llx.StringData(string(rt.Kind)),
		"destination":    llx.StringData(rt.Destination),
		"description":    llx.StringData(rt.Description),
		"target":         llx.StringData(rt.Target),
		"targetType":     optionalString(typ),
		"isDefaultRoute": isDefaultDestination(rt.Destination),
	}
}

func optionalString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

// splitRouteTarget splits a target such as "ip=10.0.0.10" into its type and
// value. A target without a type returns "" for both.
func splitRouteTarget(target string) (string, string) {
	typ, value, ok := strings.Cut(target, "=")
	if !ok || typ == "" {
		return "", ""
	}
	return strings.ToLower(strings.TrimSpace(typ)), strings.TrimSpace(value)
}

// isDefaultDestination reports whether a destination matches every address.
// An absent or unparseable destination is null.
func isDefaultDestination(dest string) *llx.RawData {
	_, n, err := net.ParseCIDR(strings.TrimSpace(dest))
	if err != nil {
		return llx.NilData
	}
	ones, _ := n.Mask.Size()
	return llx.BoolData(ones == 0)
}

// sameIP compares two addresses by value, so the 4-byte and 16-byte forms of
// one IPv4 address match.
func sameIP(a net.IP, b string) bool {
	ip := net.ParseIP(b)
	return a != nil && ip != nil && a.Equal(ip)
}

// sameBlock compares two CIDR blocks by network and prefix length.
func sameBlock(a, b string) bool {
	_, na, errA := net.ParseCIDR(strings.TrimSpace(a))
	_, nb, errB := net.ParseCIDR(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	onesA, _ := na.Mask.Size()
	onesB, _ := nb.Mask.Size()
	return na.IP.Equal(nb.IP) && onesA == onesB
}

// instanceIDByAddress returns the id of the instance whose subnet address
// equals ip, or "" when none does.
func instanceIDByAddress(attached [][]v3.SubnetInstances, ip string) string {
	for _, list := range attached {
		for _, i := range list {
			if sameIP(i.Ipv4, ip) || sameIP(i.Ipv6, ip) {
				return string(i.ID)
			}
		}
	}
	return ""
}

func (r *mqlExoscaleVpcRoute) vpc() (*mqlExoscaleVpc, error) {
	if r.cacheVpc == nil {
		nullResource(&r.Vpc)
		return nil, nil
	}
	return r.cacheVpc, nil
}

// subnet answers the subnet a Subnet route was listed on. A Subnet route seen
// only in the VPC's list is found in the route lists of the VPC's subnets.
func (r *mqlExoscaleVpcRoute) subnet() (*mqlExoscaleVpcSubnet, error) {
	if r.Kind.Data != routeKindSubnet || r.cacheVpc == nil {
		nullResource(&r.Subnet)
		return nil, nil
	}
	if r.cacheSubnet != nil {
		return r.cacheSubnet, nil
	}
	subnets := r.cacheVpc.GetSubnets()
	if subnets.Error != nil {
		return nil, subnets.Error
	}
	for _, e := range subnets.Data {
		s := e.(*mqlExoscaleVpcSubnet)
		routes := s.GetRoutes()
		if routes.Error != nil {
			return nil, routes.Error
		}
		for _, rt := range routes.Data {
			if rt.(*mqlExoscaleVpcRoute).Id.Data == r.Id.Data {
				return s, nil
			}
		}
	}
	nullResource(&r.Subnet)
	return nil, nil
}

// subnetsOf returns the VPC's subnets with their attached instances read.
func subnetsOf(vpc *mqlExoscaleVpc) ([]*mqlExoscaleVpcSubnet, error) {
	list := vpc.GetSubnets()
	if list.Error != nil {
		return nil, list.Error
	}
	out := make([]*mqlExoscaleVpcSubnet, 0, len(list.Data))
	for _, e := range list.Data {
		out = append(out, e.(*mqlExoscaleVpcSubnet))
	}
	return out, nil
}

func (r *mqlExoscaleVpcRoute) targetInstance() (*mqlExoscaleComputeInstance, error) {
	typ, value := splitRouteTarget(r.Target.Data)
	if typ != routeTargetIP || r.cacheVpc == nil {
		nullResource(&r.TargetInstance)
		return nil, nil
	}
	subnets, err := subnetsOf(r.cacheVpc)
	if err != nil {
		return nil, err
	}
	attached := make([][]v3.SubnetInstances, 0, len(subnets))
	for _, s := range subnets {
		if err := s.loadDetail(); err != nil {
			return nil, err
		}
		attached = append(attached, s.cacheInstances)
	}
	return instanceByID(r.MqlRuntime, instanceIDByAddress(attached, value), &r.TargetInstance)
}

func (r *mqlExoscaleVpcRoute) targetSubnet() (*mqlExoscaleVpcSubnet, error) {
	typ, value := splitRouteTarget(r.Target.Data)
	if typ != routeTargetBlock || r.cacheVpc == nil {
		nullResource(&r.TargetSubnet)
		return nil, nil
	}
	subnets, err := subnetsOf(r.cacheVpc)
	if err != nil {
		return nil, err
	}
	for _, s := range subnets {
		if sameBlock(s.Ipv4Block.Data, value) {
			return s, nil
		}
	}
	nullResource(&r.TargetSubnet)
	return nil, nil
}

// vpcRoutes scans the routes of the subnets the instance is attached to for
// those whose next hop is the instance. A next hop must be in the same VPC,
// so only the VPCs of the instance's subnets are read.
func (r *mqlExoscaleComputeInstance) vpcRoutes() ([]any, error) {
	subnets := r.GetVpcSubnets()
	if subnets.Error != nil {
		return nil, subnets.Error
	}
	out := []any{}
	seenVpc := map[*mqlExoscaleVpc]bool{}
	seenRoute := map[string]bool{}
	for _, e := range subnets.Data {
		vpc := e.(*mqlExoscaleVpcSubnet).cacheVpc
		if vpc == nil || seenVpc[vpc] {
			continue
		}
		seenVpc[vpc] = true
		vpcSubnets, err := subnetsOf(vpc)
		if err != nil {
			return nil, err
		}
		for _, s := range vpcSubnets {
			routes := s.GetRoutes()
			if routes.Error != nil {
				return nil, routes.Error
			}
			for _, rt := range routes.Data {
				route := rt.(*mqlExoscaleVpcRoute)
				if seenRoute[route.Id.Data] {
					continue
				}
				if typ, _ := splitRouteTarget(route.Target.Data); typ != routeTargetIP {
					continue
				}
				target := route.GetTargetInstance()
				if target.Error != nil {
					return nil, target.Error
				}
				if target.Data != nil && target.Data.Id.Data == r.Id.Data {
					seenRoute[route.Id.Data] = true
					out = append(out, route)
				}
			}
		}
	}
	return out, nil
}

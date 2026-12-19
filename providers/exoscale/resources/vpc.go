// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sync"

	v3 "github.com/exoscale/egoscale/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type mqlExoscaleVpcInternal struct {
	// Zone whose endpoint listed the VPC; its subnets are read there.
	cacheZone string
}

// vpcs lists the organization's VPCs. Every zone is asked and a VPC that
// several zones return is kept once, so the list is complete whether the API
// scopes VPCs to a zone or to the organization.
func (r *mqlExoscale) vpcs() ([]any, error) {
	items, err := listAllZones(r.MqlRuntime, "list-vpcs", func(c *v3.Client) ([]v3.ListVpcEntry, error) {
		res, err := c.ListVpcs(ctx())
		if err != nil {
			return nil, err
		}
		return res.Vpcs, nil
	})
	if err != nil {
		return nil, err
	}
	items = uniqueVpcs(items)
	out := make([]any, 0, len(items))
	for _, it := range items {
		res, err := CreateResource(r.MqlRuntime, "exoscale.vpc", vpcArgs(it.item))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlExoscaleVpc)
		m.cacheZone = it.zone
		out = append(out, m)
	}
	return out, nil
}

// uniqueVpcs keeps the first sighting of each VPC id, in input order.
func uniqueVpcs(items []zoned[v3.ListVpcEntry]) []zoned[v3.ListVpcEntry] {
	seen := make(map[v3.UUID]bool, len(items))
	out := make([]zoned[v3.ListVpcEntry], 0, len(items))
	for _, it := range items {
		if seen[it.item.ID] {
			continue
		}
		seen[it.item.ID] = true
		out = append(out, it)
	}
	return out
}

func vpcArgs(v v3.ListVpcEntry) map[string]*llx.RawData {
	var opts v3.VpcDHCPOptions
	if v.DHCPOptions != nil {
		opts = *v.DHCPOptions
	}
	return map[string]*llx.RawData{
		"__id":         llx.StringData("exoscale.vpc/" + string(v.ID)),
		"id":           llx.StringData(string(v.ID)),
		"name":         llx.StringData(v.Name),
		"description":  llx.StringData(v.Description),
		"isDefault":    boolData(v.Default),
		"labels":       labelData(v.Labels),
		"createdAt":    timeData(v.CreatedAT),
		"dnsServers":   ipArrayData(opts.DNSServers),
		"ntpServers":   ipArrayData(opts.NtpServers),
		"domainSearch": stringArrayData(opts.DomainSearch),
	}
}

func (r *mqlExoscaleVpc) subnets() ([]any, error) {
	z, ok, err := zoneByName(r.MqlRuntime, r.cacheZone)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("exoscale.vpc %s: zone %q is not queried by this connection", r.Id.Data, r.cacheZone)
	}
	res, err := conn(r.MqlRuntime).ZoneClient(z).ListSubnets(ctx(), v3.UUID(r.Id.Data))
	if err != nil {
		return nil, classifyError(err, "list-subnets")
	}
	out := make([]any, 0, len(res.Subnets))
	for _, s := range res.Subnets {
		created, err := CreateResource(r.MqlRuntime, "exoscale.vpc.subnet", subnetArgs(s))
		if err != nil {
			return nil, err
		}
		m := created.(*mqlExoscaleVpcSubnet)
		m.cacheVpc = r
		out = append(out, m)
	}
	return out, nil
}

func subnetArgs(s v3.ListSubnetEntry) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("exoscale.vpc.subnet/" + string(s.ID)),
		"id":           llx.StringData(string(s.ID)),
		"name":         llx.StringData(s.Name),
		"description":  llx.StringData(s.Description),
		"addressSpace": llx.StringData(string(s.AddressSpace)),
		"ipv4Block":    llx.StringData(s.Ipv4Block),
		"labels":       labelData(s.Labels),
		"createdAt":    timeData(s.CreatedAT),
	}
}

type mqlExoscaleVpcSubnetInternal struct {
	cacheVpc *mqlExoscaleVpc

	// The list call leaves out the attached instances; one GetSubnet call
	// reads them for instances() and for route target resolution.
	detailLock     sync.Mutex
	detailDone     bool
	detailErr      error
	cacheInstances []v3.SubnetInstances
}

func (r *mqlExoscaleVpcSubnet) vpc() (*mqlExoscaleVpc, error) {
	if r.cacheVpc == nil {
		nullResource(&r.Vpc)
		return nil, nil
	}
	return r.cacheVpc, nil
}

// loadDetail reads GetSubnet once, since the list call leaves out the
// attached instances.
func (r *mqlExoscaleVpcSubnet) loadDetail() error {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailDone {
		return r.detailErr
	}
	r.detailDone = true
	if r.cacheVpc == nil {
		return nil
	}
	z, ok, err := zoneByName(r.MqlRuntime, r.cacheVpc.cacheZone)
	if err != nil {
		r.detailErr = err
		return err
	}
	if !ok {
		r.detailErr = fmt.Errorf("exoscale.vpc.subnet %s: zone %q is not queried by this connection", r.Id.Data, r.cacheVpc.cacheZone)
		return r.detailErr
	}
	s, err := conn(r.MqlRuntime).ZoneClient(z).GetSubnet(ctx(), v3.UUID(r.cacheVpc.Id.Data), v3.UUID(r.Id.Data))
	if err != nil {
		r.detailErr = classifyError(err, "get-subnet")
		return r.detailErr
	}
	r.cacheInstances = s.Instances
	return nil
}

func (r *mqlExoscaleVpcSubnet) instances() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return instancesByID(r.MqlRuntime, uuidStrings(r.cacheInstances, func(i v3.SubnetInstances) v3.UUID { return i.ID }))
}

// vpcSubnetsByID resolves subnet ids through the subnets of the listed VPCs.
// No id means no lookup, so an organization without VPCs answers an empty
// list rather than the VPC API's refusal.
func vpcSubnetsByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	ns, err := root(runtime)
	if err != nil {
		return nil, err
	}
	vpcs := ns.GetVpcs()
	if vpcs.Error != nil {
		return nil, vpcs.Error
	}
	var all []any
	for _, e := range vpcs.Data {
		subnets := e.(*mqlExoscaleVpc).GetSubnets()
		if subnets.Error != nil {
			return nil, subnets.Error
		}
		all = append(all, subnets.Data...)
	}
	return pickByID(all, ids, func(s *mqlExoscaleVpcSubnet) string { return s.Id.Data }), nil
}

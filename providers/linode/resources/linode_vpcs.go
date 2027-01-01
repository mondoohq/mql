// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// mqlLinodeVpcInternal keeps the subnets the VPC list carries, so the
// subnets of a VPC cost no call beyond that list.
type mqlLinodeVpcInternal struct {
	cacheSubnets []linodego.VPCSubnet
}

// mqlLinodeVpcSubnetInternal keeps the id of the VPC the subnet belongs to
// and only the ids of what is attached to it.
type mqlLinodeVpcSubnetInternal struct {
	cacheVpcId           int
	cacheInstanceIDs     []int
	cacheDatabaseIDs     []int
	cacheNodeBalancerIDs []int
}

// vpcs lists the VPCs of the account. Every VPC carries its subnets and
// what is attached to them.
func (r *mqlLinode) vpcs() ([]any, error) {
	vpcs, err := conn(r.MqlRuntime).Client().ListVPCs(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeVPC)
	}
	out := make([]any, 0, len(vpcs))
	for i := range vpcs {
		res, err := CreateResource(r.MqlRuntime, "linode.vpc", vpcArgs(&vpcs[i]))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeVpc)
		m.cacheSubnets = vpcs[i].Subnets
		out = append(out, m)
	}
	return out, nil
}

// ipv6Ranges renders the IPv6 ranges of a VPC or subnet, skipping empty
// entries.
func ipv6Ranges(in []linodego.VPCIPv6Range) []string {
	out := make([]string, 0, len(in))
	for _, r := range in {
		if r.Range != "" {
			out = append(out, r.Range)
		}
	}
	return out
}

func vpcArgs(v *linodego.VPC) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData(fmt.Sprintf("linode.vpc/%d", v.ID)),
		"id":          llx.IntData(v.ID),
		"label":       llx.StringData(v.Label),
		"description": optString(v.Description),
		"region":      llx.StringData(v.Region),
		"ipv6Ranges":  strArrayData(ipv6Ranges(v.IPv6)),
		"createdAt":   llx.TimeDataPtr(v.Created),
		"updatedAt":   llx.TimeDataPtr(v.Updated),
	}
}

func (r *mqlLinodeVpc) id() (string, error) {
	return fmt.Sprintf("linode.vpc/%d", r.Id.Data), nil
}

func subnetArgs(vpcID int64, s *linodego.VPCSubnet) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":       llx.StringData(fmt.Sprintf("linode.vpc/%d/subnet/%d", vpcID, s.ID)),
		"id":         llx.IntData(s.ID),
		"label":      llx.StringData(s.Label),
		"ipv4Range":  optString(s.IPv4),
		"ipv6Ranges": strArrayData(ipv6Ranges(s.IPv6)),
		"createdAt":  llx.TimeDataPtr(s.Created),
		"updatedAt":  llx.TimeDataPtr(s.Updated),
	}
}

// subnetAttachmentIDs returns the ids of the instances, managed databases
// and NodeBalancers attached to a subnet, in the order the API lists them.
func subnetAttachmentIDs(s *linodego.VPCSubnet) (instances, databases, nodeBalancers []int) {
	for _, l := range s.Linodes {
		instances = append(instances, l.ID)
	}
	for _, d := range s.Databases {
		databases = append(databases, d.ID)
	}
	for _, n := range s.Nodebalancers {
		nodeBalancers = append(nodeBalancers, n.ID)
	}
	return instances, databases, nodeBalancers
}

func (r *mqlLinodeVpc) subnets() ([]any, error) {
	out := make([]any, 0, len(r.cacheSubnets))
	for i := range r.cacheSubnets {
		s := &r.cacheSubnets[i]
		res, err := CreateResource(r.MqlRuntime, "linode.vpc.subnet", subnetArgs(r.Id.Data, s))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeVpcSubnet)
		m.cacheVpcId = int(r.Id.Data)
		m.cacheInstanceIDs, m.cacheDatabaseIDs, m.cacheNodeBalancerIDs = subnetAttachmentIDs(s)
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlLinodeVpcSubnet) id() (string, error) {
	return fmt.Sprintf("linode.vpc/%d/subnet/%d", r.cacheVpcId, r.Id.Data), nil
}

func (r *mqlLinode) vpcIndex() (map[int64]*mqlLinodeVpc, error) {
	err := buildIndex(r, r.GetVpcs(), func() bool { return r.vpcsByID != nil }, func(items []any) {
		r.vpcsByID = byInt64ID(items, func(x *mqlLinodeVpc) int64 { return x.Id.Data })
	})
	return r.vpcsByID, err
}

// subnetIndex indexes the subnets of every VPC by id. Subnet ids are unique
// across the VPCs of an account, and the subnets come with the VPC list.
func (r *mqlLinode) subnetIndex() (map[int64]*mqlLinodeVpcSubnet, error) {
	var subnetErr error
	err := buildIndex(r, r.GetVpcs(), func() bool { return r.subnetsByID != nil }, func(items []any) {
		idx := map[int64]*mqlLinodeVpcSubnet{}
		for _, x := range items {
			subnets := x.(*mqlLinodeVpc).GetSubnets()
			if subnets.Error != nil {
				subnetErr = subnets.Error
				return
			}
			for _, s := range subnets.Data {
				sn := s.(*mqlLinodeVpcSubnet)
				idx[sn.Id.Data] = sn
			}
		}
		r.subnetsByID = idx
	})
	if err == nil {
		err = subnetErr
	}
	return r.subnetsByID, err
}

// vpcByID resolves a VPC through the root list, so a reference costs no
// call beyond that list. An id of zero, or one the list does not hold, is
// no VPC.
func vpcByID(runtime *plugin.Runtime, id int) (*mqlLinodeVpc, error) {
	if id == 0 {
		return nil, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.vpcIndex()
	if err != nil {
		return nil, err
	}
	return idx[int64(id)], nil
}

// subnetByID resolves a VPC subnet through the root VPC list.
func subnetByID(runtime *plugin.Runtime, id int) (*mqlLinodeVpcSubnet, error) {
	if id == 0 {
		return nil, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.subnetIndex()
	if err != nil {
		return nil, err
	}
	return idx[int64(id)], nil
}

func (r *mqlLinodeVpcSubnet) vpc() (*mqlLinodeVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcId)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlLinodeVpcSubnet) instances() ([]any, error) {
	return instancesByID(r.MqlRuntime, r.cacheInstanceIDs)
}

// interfaces reads the interfaces of every attached instance and keeps those
// in this subnet: one interface list per attached instance, shared with the
// `interfaces` field of that instance.
func (r *mqlLinodeVpcSubnet) interfaces() ([]any, error) {
	instances, err := instancesByID(r.MqlRuntime, r.cacheInstanceIDs)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, x := range instances {
		ifaces := x.(*mqlLinodeInstance).GetInterfaces()
		if ifaces.Error != nil {
			return nil, ifaces.Error
		}
		for _, y := range ifaces.Data {
			if int64(y.(*mqlLinodeInstanceInterface).cacheSubnetId) == r.Id.Data {
				out = append(out, y)
			}
		}
	}
	return out, nil
}

// pickByID returns the entries of an id index with the given ids, in the
// order the ids are given, skipping ids the index does not hold.
func pickByID[T any](idx map[int64]T, ids []int) []any {
	out := []any{}
	for _, id := range ids {
		if x, ok := idx[int64(id)]; ok {
			out = append(out, x)
		}
	}
	return out
}

func (r *mqlLinodeVpcSubnet) databases() ([]any, error) {
	if len(r.cacheDatabaseIDs) == 0 {
		return []any{}, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.databaseIndex()
	if err != nil {
		return nil, err
	}
	return pickByID(idx, r.cacheDatabaseIDs), nil
}

func (r *mqlLinodeVpcSubnet) nodeBalancers() ([]any, error) {
	if len(r.cacheNodeBalancerIDs) == 0 {
		return []any{}, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.nodeBalancerIndex()
	if err != nil {
		return nil, err
	}
	return pickByID(idx, r.cacheNodeBalancerIDs), nil
}

func (r *mqlLinodeInstanceInterface) vpc() (*mqlLinodeVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcId)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlLinodeInstanceInterface) subnet() (*mqlLinodeVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetId)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlLinodeDatabase) vpc() (*mqlLinodeVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcId)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlLinodeDatabase) subnet() (*mqlLinodeVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetId)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

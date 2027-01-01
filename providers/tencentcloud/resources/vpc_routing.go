// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// The paths out of and between VPCs: route tables with their routes, NAT
// gateways, peering connections, and VPN gateways.

// vpcLookup resolves an ID through one of the cached lists of the VPC root.
// An empty ID, or one the list does not hold, yields the zero value.
func vpcLookup[T any](runtime *plugin.Runtime, id string,
	pick func(*mqlTencentcloudVpc) (*idIndex[T], *plugin.TValue[[]any]), key func(T) string,
) (T, error) {
	var zero T
	if id == "" {
		return zero, nil
	}
	root, err := vpcRoot(runtime)
	if err != nil {
		return zero, err
	}
	ix, list := pick(root)
	idx, err := ix.get(list, key)
	if err != nil {
		return zero, err
	}
	return idx[id], nil
}

func routeTableByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcRouteTable, error) {
	return vpcLookup(runtime, id, func(r *mqlTencentcloudVpc) (*idIndex[*mqlTencentcloudVpcRouteTable], *plugin.TValue[[]any]) {
		return &r.routeTableIdx, r.GetRouteTables()
	}, func(t *mqlTencentcloudVpcRouteTable) string { return t.RouteTableId.Data })
}

func natGatewayByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcNatGateway, error) {
	return vpcLookup(runtime, id, func(r *mqlTencentcloudVpc) (*idIndex[*mqlTencentcloudVpcNatGateway], *plugin.TValue[[]any]) {
		return &r.natGatewayIdx, r.GetNatGateways()
	}, func(g *mqlTencentcloudVpcNatGateway) string { return g.NatGatewayId.Data })
}

func vpnGatewayByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcVpnGateway, error) {
	return vpcLookup(runtime, id, func(r *mqlTencentcloudVpc) (*idIndex[*mqlTencentcloudVpcVpnGateway], *plugin.TValue[[]any]) {
		return &r.vpnGatewayIdx, r.GetVpnGateways()
	}, func(g *mqlTencentcloudVpcVpnGateway) string { return g.VpnGatewayId.Data })
}

func peeringConnectionByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcPeeringConnection, error) {
	return vpcLookup(runtime, id, func(r *mqlTencentcloudVpc) (*idIndex[*mqlTencentcloudVpcPeeringConnection], *plugin.TValue[[]any]) {
		return &r.peeringConnectionIdx, r.GetPeeringConnections()
	}, func(p *mqlTencentcloudVpcPeeringConnection) string { return p.PeeringConnectionId.Data })
}

func eipByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcEip, error) {
	return vpcLookup(runtime, id, func(r *mqlTencentcloudVpc) (*idIndex[*mqlTencentcloudVpcEip], *plugin.TValue[[]any]) {
		return &r.eipIdx, r.GetEips()
	}, func(e *mqlTencentcloudVpcEip) string { return e.AddressId.Data })
}

// ---- route tables ----

type mqlTencentcloudVpcRouteTableInternal struct {
	cacheVpcID     string
	cacheSubnetIDs []string
}

func (r *mqlTencentcloudVpc) routeTables() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeRouteTables", fetchRouteTables, func(region string, t *vpc.RouteTable) (plugin.Resource, error) {
		tableID := strVal(t.RouteTableId)
		routes := make([]any, 0, len(t.RouteSet))
		for i, rt := range t.RouteSet {
			if rt == nil {
				continue
			}
			route, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.routeTable.route", routeArgs(region, tableID, i, rt))
			if err != nil {
				return nil, err
			}
			routes = append(routes, route)
		}
		args := routeTableArgs(region, t)
		args["routes"] = llx.ArrayData(routes, types.Resource("tencentcloud.vpc.routeTable.route"))
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.routeTable", args)
		if err != nil {
			return nil, err
		}
		table := res.(*mqlTencentcloudVpcRouteTable)
		table.cacheVpcID = strVal(t.VpcId)
		table.cacheSubnetIDs = routeTableSubnetIDs(t)
		return table, nil
	})
}

func routeTableArgs(region string, t *vpc.RouteTable) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("tencentcloud.vpc.routeTable/" + region + "/" + strVal(t.RouteTableId)),
		"routeTableId": llx.StringDataPtr(t.RouteTableId),
		"name":         llx.StringDataPtr(t.RouteTableName),
		"region":       llx.StringData(region),
		"isDefault":    llx.BoolDataPtr(t.Main),
		"createdAt":    llx.TimeDataPtr(parseTencentTime(t.CreatedTime)),
		"tags":         vpcTags(t.TagSet),
	}
}

// routeTableSubnetIDs lists the subnets associated with a route table, each
// once.
func routeTableSubnetIDs(t *vpc.RouteTable) []string {
	ids := []string{}
	seen := map[string]bool{}
	for _, a := range t.AssociationSet {
		if a == nil {
			continue
		}
		if id := strVal(a.SubnetId); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// routeArgs maps one route. RouteItemId is the route's own ID; the position
// in the answer stands in for it when the API leaves it out, so two such
// routes never share an id.
func routeArgs(region, tableID string, pos int, rt *vpc.Route) map[string]*llx.RawData {
	key := strVal(rt.RouteItemId)
	if key == "" {
		key = "#" + strconv.Itoa(pos)
	}
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("tencentcloud.vpc.routeTable.route/" + region + "/" + tableID + "/" + key),
		"routeItemId":              llx.StringDataPtr(rt.RouteItemId),
		"destinationCidrBlock":     llx.StringDataPtr(rt.DestinationCidrBlock),
		"destinationIpv6CidrBlock": llx.StringDataPtr(rt.DestinationIpv6CidrBlock),
		"isDefault":                llx.BoolDataPtr(isDefaultDestination(strVal(rt.DestinationCidrBlock), strVal(rt.DestinationIpv6CidrBlock))),
		"gatewayType":              llx.StringDataPtr(rt.GatewayType),
		"gatewayId":                llx.StringDataPtr(rt.GatewayId),
		"enabled":                  llx.BoolDataPtr(rt.Enabled),
		"routeType":                llx.StringDataPtr(rt.RouteType),
		"description":              llx.StringDataPtr(rt.RouteDescription),
		"createdAt":                llx.TimeDataPtr(parseTencentTime(rt.CreatedTime)),
	}
}

// isDefaultDestination reports whether a route's destination is every
// address. A route without a destination has no answer.
func isDefaultDestination(cidr, ipv6Cidr string) *bool {
	cidr, ipv6Cidr = strings.TrimSpace(cidr), strings.TrimSpace(ipv6Cidr)
	if cidr == "" && ipv6Cidr == "" {
		return nil
	}
	res := cidr == "0.0.0.0/0" || ipv6Cidr == "::/0"
	return &res
}

func (r *mqlTencentcloudVpcRouteTable) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudVpcRouteTable) subnets() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheSubnetIDs {
		s, err := subnetByID(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if s != nil {
			res = append(res, s)
		}
	}
	return res, nil
}

func (r *mqlTencentcloudVpcSubnet) routeTable() (*mqlTencentcloudVpcRouteTable, error) {
	t, err := routeTableByID(r.MqlRuntime, r.cacheRouteTableID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.RouteTable.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

// routeGatewayID returns the next hop of a route when it is of the wanted
// type, and nothing otherwise.
func routeGatewayID(gatewayType, gatewayID, want string) string {
	if gatewayType != want {
		return ""
	}
	return gatewayID
}

func (r *mqlTencentcloudVpcRouteTableRoute) natGateway() (*mqlTencentcloudVpcNatGateway, error) {
	g, err := natGatewayByID(r.MqlRuntime, routeGatewayID(r.GatewayType.Data, r.GatewayId.Data, "NAT"))
	if err != nil {
		return nil, err
	}
	if g == nil {
		r.NatGateway.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return g, nil
}

func (r *mqlTencentcloudVpcRouteTableRoute) vpnGateway() (*mqlTencentcloudVpcVpnGateway, error) {
	g, err := vpnGatewayByID(r.MqlRuntime, routeGatewayID(r.GatewayType.Data, r.GatewayId.Data, "VPN"))
	if err != nil {
		return nil, err
	}
	if g == nil {
		r.VpnGateway.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return g, nil
}

func (r *mqlTencentcloudVpcRouteTableRoute) peeringConnection() (*mqlTencentcloudVpcPeeringConnection, error) {
	p, err := peeringConnectionByID(r.MqlRuntime, routeGatewayID(r.GatewayType.Data, r.GatewayId.Data, "PEERCONNECTION"))
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.PeeringConnection.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func initTencentcloudVpcRouteTable(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.routeTable", args, vpcList(runtime, (*mqlTencentcloudVpc).GetRouteTables),
		selector[*mqlTencentcloudVpcRouteTable]{"routeTableId", func(t *mqlTencentcloudVpcRouteTable) any { return t.RouteTableId.Data }},
	)
}

// ---- NAT gateways ----

type mqlTencentcloudVpcNatGatewayInternal struct {
	cacheVpcID            string
	cacheSubnetID         string
	cacheAddressIDs       []string
	cacheSecurityGroupIDs []string
}

func (r *mqlTencentcloudVpc) natGateways() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeNatGateways", fetchNatGateways, func(region string, g *vpc.NatGateway) (plugin.Resource, error) {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.natGateway", natGatewayArgs(region, g))
		if err != nil {
			return nil, err
		}
		nat := res.(*mqlTencentcloudVpcNatGateway)
		nat.cacheVpcID = strVal(g.VpcId)
		nat.cacheSubnetID = strVal(g.SubnetId)
		nat.cacheAddressIDs, _ = natGatewayAddresses(g)
		for _, sg := range g.SecurityGroupSet {
			if id := strVal(sg); id != "" {
				nat.cacheSecurityGroupIDs = append(nat.cacheSecurityGroupIDs, id)
			}
		}
		return nat, nil
	})
}

// natGatewayAddresses returns the elastic IP IDs and the public IP addresses
// bound to a NAT gateway.
func natGatewayAddresses(g *vpc.NatGateway) (ids []string, ips []any) {
	ips = []any{}
	for _, a := range g.PublicIpAddressSet {
		if a == nil {
			continue
		}
		if id := strVal(a.AddressId); id != "" {
			ids = append(ids, id)
		}
		if ip := strVal(a.PublicIpAddress); ip != "" {
			ips = append(ips, ip)
		}
	}
	return ids, ips
}

// restrictedState reads a RestrictState. NORMAL is not restricted and
// RESTRICTED is; an absent or any other value has no answer.
func restrictedState(state *string) *bool {
	var res bool
	switch strVal(state) {
	case "NORMAL":
	case "RESTRICTED":
		res = true
	default:
		return nil
	}
	return &res
}

func natGatewayArgs(region string, g *vpc.NatGateway) map[string]*llx.RawData {
	_, ips := natGatewayAddresses(g)
	return map[string]*llx.RawData{
		"__id":                      llx.StringData("tencentcloud.vpc.natGateway/" + region + "/" + strVal(g.NatGatewayId)),
		"natGatewayId":              llx.StringDataPtr(g.NatGatewayId),
		"name":                      llx.StringDataPtr(g.NatGatewayName),
		"region":                    llx.StringData(region),
		"zone":                      llx.StringDataPtr(g.Zone),
		"state":                     llx.StringDataPtr(g.State),
		"networkState":              llx.StringDataPtr(g.NetworkState),
		"restricted":                llx.BoolDataPtr(restrictedState(g.RestrictState)),
		"publicIpAddresses":         llx.ArrayData(ips, types.String),
		"maxBandwidthOutMbps":       llx.IntDataPtr(u64Ptr(g.InternetMaxBandwidthOut)),
		"maxConcurrentConnections":  llx.IntDataPtr(u64Ptr(g.MaxConcurrentConnection)),
		"deletionProtectionEnabled": llx.BoolDataPtr(g.DeletionProtectionEnabled),
		"createdAt":                 llx.TimeDataPtr(parseTencentTime(g.CreatedTime)),
		"tags":                      vpcTags(g.TagSet),
	}
}

func (r *mqlTencentcloudVpcNatGateway) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudVpcNatGateway) subnet() (*mqlTencentcloudVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudVpcNatGateway) eips() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheAddressIDs {
		e, err := eipByID(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if e != nil {
			res = append(res, e)
		}
	}
	return res, nil
}

func (r *mqlTencentcloudVpcNatGateway) securityGroups() ([]any, error) {
	return securityGroupsByID(r.MqlRuntime, r.cacheSecurityGroupIDs)
}

func initTencentcloudVpcNatGateway(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.natGateway", args, vpcList(runtime, (*mqlTencentcloudVpc).GetNatGateways),
		selector[*mqlTencentcloudVpcNatGateway]{"natGatewayId", func(g *mqlTencentcloudVpcNatGateway) any { return g.NatGatewayId.Data }},
	)
}

// ---- peering connections ----

type mqlTencentcloudVpcPeeringConnectionInternal struct {
	cacheVpcID string
}

func (r *mqlTencentcloudVpc) peeringConnections() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeVpcPeeringConnections", fetchPeeringConnections, func(region string, p *vpc.PeerConnection) (plugin.Resource, error) {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.peeringConnection", peeringConnectionArgs(region, p))
		if err != nil {
			return nil, err
		}
		pc := res.(*mqlTencentcloudVpcPeeringConnection)
		pc.cacheVpcID = strVal(p.SourceVpcId)
		return pc, nil
	})
}

// accountID formats a UIN or an app ID. Nil and 0 mean that the API did not
// report one.
func accountID(v *int64) *string {
	if v == nil || *v <= 0 {
		return nil
	}
	s := strconv.FormatInt(*v, 10)
	return &s
}

// peeringCrossAccount reports whether the two sides of a peering connection
// belong to different accounts. It compares the UINs of the two sides, and
// their app IDs when the UINs are not both reported. Without either pair
// there is no answer.
func peeringCrossAccount(p *vpc.PeerConnection) *bool {
	own, peer := accountID(p.SourceUin), accountID(p.DestinationUin)
	if own == nil || peer == nil {
		own, peer = accountID(p.AppId), accountID(p.PeerAppId)
	}
	if own == nil || peer == nil {
		return nil
	}
	res := *own != *peer
	return &res
}

// peerVpcID returns the VPC on the peer side. The API reports it in
// PeerVpcId and in DestinationVpcId.
func peerVpcID(p *vpc.PeerConnection) *string {
	if id := nonEmpty(p.PeerVpcId); id != nil {
		return id
	}
	return nonEmpty(p.DestinationVpcId)
}

func peeringConnectionArgs(region string, p *vpc.PeerConnection) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                llx.StringData("tencentcloud.vpc.peeringConnection/" + region + "/" + strVal(p.PeeringConnectionId)),
		"peeringConnectionId": llx.StringDataPtr(p.PeeringConnectionId),
		"name":                llx.StringDataPtr(p.PeeringConnectionName),
		"region":              llx.StringData(region),
		"state":               llx.StringDataPtr(p.State),
		"type":                llx.StringDataPtr(p.Type),
		"ownerUin":            llx.StringDataPtr(accountID(p.SourceUin)),
		"peerUin":             llx.StringDataPtr(accountID(p.DestinationUin)),
		"crossAccount":        llx.BoolDataPtr(peeringCrossAccount(p)),
		"peerRegion":          llx.StringDataPtr(nonEmpty(p.DestinationRegion)),
		"peerVpcId":           llx.StringDataPtr(peerVpcID(p)),
		"createdAt":           llx.TimeDataPtr(parseTencentTime(p.CreateTime)),
		"tags":                vpcTags(p.TagSet),
	}
}

func (r *mqlTencentcloudVpcPeeringConnection) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

// peerVpc resolves the VPC on the peer side through the VPCs in scope. A VPC
// of another account, or in a region out of scope, is not among them.
func (r *mqlTencentcloudVpcPeeringConnection) peerVpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.PeerVpcId.Data)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.PeerVpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func initTencentcloudVpcPeeringConnection(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.peeringConnection", args, vpcList(runtime, (*mqlTencentcloudVpc).GetPeeringConnections),
		selector[*mqlTencentcloudVpcPeeringConnection]{"peeringConnectionId", func(p *mqlTencentcloudVpcPeeringConnection) any { return p.PeeringConnectionId.Data }},
	)
}

// ---- VPN gateways ----

type mqlTencentcloudVpcVpnGatewayInternal struct {
	cacheVpcID string
}

func (r *mqlTencentcloudVpc) vpnGateways() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeVpnGateways", fetchVpnGateways, func(region string, g *vpc.VpnGateway) (plugin.Resource, error) {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.vpnGateway", vpnGatewayArgs(region, g))
		if err != nil {
			return nil, err
		}
		gw := res.(*mqlTencentcloudVpcVpnGateway)
		gw.cacheVpcID = strVal(g.VpcId)
		return gw, nil
	})
}

func vpnGatewayArgs(region string, g *vpc.VpnGateway) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringData("tencentcloud.vpc.vpnGateway/" + region + "/" + strVal(g.VpnGatewayId)),
		"vpnGatewayId":           llx.StringDataPtr(g.VpnGatewayId),
		"name":                   llx.StringDataPtr(g.VpnGatewayName),
		"region":                 llx.StringData(region),
		"zone":                   llx.StringDataPtr(g.Zone),
		"type":                   llx.StringDataPtr(g.Type),
		"state":                  llx.StringDataPtr(g.State),
		"publicIpAddress":        llx.StringDataPtr(nonEmpty(g.PublicIpAddress)),
		"publicIpAddressBlocked": llx.BoolDataPtr(g.IsAddressBlocked),
		"maxBandwidthOutMbps":    llx.IntDataPtr(u64Ptr(g.InternetMaxBandwidthOut)),
		"createdAt":              llx.TimeDataPtr(parseTencentTime(g.CreatedTime)),
		"expiresAt":              llx.TimeDataPtr(parseTencentTime(g.ExpiredTime)),
		"tags":                   vpcTags(g.TagSet),
	}
}

func (r *mqlTencentcloudVpcVpnGateway) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func initTencentcloudVpcVpnGateway(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.vpnGateway", args, vpcList(runtime, (*mqlTencentcloudVpc).GetVpnGateways),
		selector[*mqlTencentcloudVpcVpnGateway]{"vpnGatewayId", func(g *mqlTencentcloudVpcVpnGateway) any { return g.VpnGatewayId.Data }},
	)
}

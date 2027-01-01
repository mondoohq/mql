// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"sync"

	vpc "github.com/scaleway/scaleway-sdk-go/api/vpc/v2"
	vpcgw "github.com/scaleway/scaleway-sdk-go/api/vpcgw/v2"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const permVPCReadOnly = "VPCReadOnly"
const permVPCGatewayReadOnly = "VPCGatewayReadOnly"

// ---- VPCs ----

type mqlScalewayVpcInternal struct {
	cacheProjectID string
	aclIPv4        vpcACLCache
	aclIPv6        vpcACLCache
}

// vpcACLCache holds the Network ACL of one IP family, read once and shared by
// the rules and the default policy fields.
type vpcACLCache struct {
	once sync.Once
	acl  *vpc.GetACLResponse
	err  error
}

func (r *mqlScaleway) vpcs() ([]any, error) {
	api := vpc.NewAPI(conn(r.MqlRuntime).Client())
	org := conn(r.MqlRuntime).OrganizationID()
	vpcs, err := listAllRegions(r.MqlRuntime, api.Regions(), permVPCReadOnly, func(rg scw.Region) ([]*vpc.VPC, error) {
		resp, err := api.ListVPCs(&vpc.ListVPCsRequest{Region: rg, OrganizationID: &org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Vpcs, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(vpcs))
	for _, v := range vpcs {
		if v == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.vpc", map[string]*llx.RawData{
			"__id":                           llx.StringData("scaleway.vpc/" + string(v.Region) + "/" + v.ID),
			"id":                             llx.StringData(v.ID),
			"name":                           llx.StringData(v.Name),
			"region":                         llx.StringData(string(v.Region)),
			"tags":                           llx.ArrayData(tagsToAny(v.Tags), types.String),
			"isDefault":                      llx.BoolData(v.IsDefault),
			"routingEnabled":                 llx.BoolData(v.RoutingEnabled),
			"customRoutesPropagationEnabled": llx.BoolData(v.CustomRoutesPropagationEnabled),
			"transitivityEnabled":            llx.BoolData(v.TransitivityEnabled),
			"createdAt":                      llx.TimeDataPtr(v.CreatedAt),
			"updatedAt":                      llx.TimeDataPtr(v.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayVpc).cacheProjectID = v.ProjectID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayVpc) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayVpc) privateNetworks() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	pns := rt.GetPrivateNetworks()
	if pns.Error != nil {
		return nil, pns.Error
	}
	return filterList(pns.Data, func(pn *mqlScalewayVpcPrivateNetwork) bool { return pn.cacheVpcID == r.Id.Data }), nil
}

// fetchACL reads the VPC's Network ACL of one IP family. The API keeps a
// separate rule list and default policy for IPv4 and for IPv6.
func (r *mqlScalewayVpc) fetchACL(ipv6 bool) (*vpc.GetACLResponse, error) {
	c := &r.aclIPv4
	if ipv6 {
		c = &r.aclIPv6
	}
	c.once.Do(func() {
		resp, err := vpc.NewAPI(conn(r.MqlRuntime).Client()).GetACL(&vpc.GetACLRequest{
			Region: scw.Region(r.Region.Data),
			VpcID:  r.Id.Data,
			IsIPv6: ipv6,
		})
		if err != nil {
			c.err = classifyError(err, permVPCReadOnly)
			return
		}
		c.acl = resp
	})
	return c.acl, c.err
}

func (r *mqlScalewayVpc) aclRules(ipv6 bool) ([]any, error) {
	acl, err := r.fetchACL(ipv6)
	if err != nil {
		return nil, err
	}
	return vpcACLDicts(acl.Rules), nil
}

func (r *mqlScalewayVpc) aclDefaultPolicy(ipv6 bool) (string, error) {
	acl, err := r.fetchACL(ipv6)
	if err != nil {
		return "", err
	}
	return enumString(acl.DefaultPolicy), nil
}

func (r *mqlScalewayVpc) aclIpv4Rules() ([]any, error) { return r.aclRules(false) }

func (r *mqlScalewayVpc) aclIpv4DefaultPolicy() (string, error) { return r.aclDefaultPolicy(false) }

func (r *mqlScalewayVpc) aclIpv6Rules() ([]any, error) { return r.aclRules(true) }

func (r *mqlScalewayVpc) aclIpv6DefaultPolicy() (string, error) { return r.aclDefaultPolicy(true) }

// vpcACLDicts renders Network ACL rules in the order the API returns them,
// which is the order they are evaluated in.
func vpcACLDicts(rules []*vpc.ACLRule) []any {
	out := make([]any, 0, len(rules))
	for _, a := range rules {
		if a == nil {
			continue
		}
		out = append(out, map[string]any{
			"protocol":            string(a.Protocol),
			"source":              ipNetString(a.Source),
			"sourcePortLow":       int64(a.SrcPortLow),
			"sourcePortHigh":      int64(a.SrcPortHigh),
			"destination":         ipNetString(a.Destination),
			"destinationPortLow":  int64(a.DstPortLow),
			"destinationPortHigh": int64(a.DstPortHigh),
			"action":              enumString(a.Action),
			"description":         strPtr(a.Description),
		})
	}
	return out
}

// ---- Private Networks ----

type mqlScalewayVpcPrivateNetworkInternal struct {
	cacheProjectID string
	cacheVpcID     string
}

func (r *mqlScaleway) privateNetworks() ([]any, error) {
	api := vpc.NewAPI(conn(r.MqlRuntime).Client())
	org := conn(r.MqlRuntime).OrganizationID()
	pns, err := listAllRegions(r.MqlRuntime, api.Regions(), permVPCReadOnly, func(rg scw.Region) ([]*vpc.PrivateNetwork, error) {
		resp, err := api.ListPrivateNetworks(&vpc.ListPrivateNetworksRequest{Region: rg, OrganizationID: &org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.PrivateNetworks, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(pns))
	for _, pn := range pns {
		if pn == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.vpc.privateNetwork", privateNetworkArgs(pn))
		if err != nil {
			return nil, err
		}
		mpn := res.(*mqlScalewayVpcPrivateNetwork)
		mpn.cacheProjectID = pn.ProjectID
		mpn.cacheVpcID = pn.VpcID
		out = append(out, res)
	}
	return out, nil
}

func privateNetworkArgs(pn *vpc.PrivateNetwork) map[string]*llx.RawData {
	ipv4, ipv6 := splitSubnets(pn.Subnets)
	return map[string]*llx.RawData{
		"__id":                           llx.StringData("scaleway.vpc.privateNetwork/" + string(pn.Region) + "/" + pn.ID),
		"id":                             llx.StringData(pn.ID),
		"name":                           llx.StringData(pn.Name),
		"region":                         llx.StringData(string(pn.Region)),
		"tags":                           llx.ArrayData(tagsToAny(pn.Tags), types.String),
		"ipv4Subnet":                     llx.StringData(ipv4),
		"ipv6Subnets":                    llx.ArrayData(strsToAny(ipv6), types.String),
		"dhcpEnabled":                    llx.BoolData(pn.DHCPEnabled),
		"defaultRoutePropagationEnabled": llx.BoolData(pn.DefaultRoutePropagationEnabled),
		"createdAt":                      llx.TimeDataPtr(pn.CreatedAt),
		"updatedAt":                      llx.TimeDataPtr(pn.UpdatedAt),
	}
}

// splitSubnets returns the first IPv4 subnet and every IPv6 subnet.
func splitSubnets(subnets []*vpc.Subnet) (string, []string) {
	ipv4 := ""
	ipv6 := []string{}
	for _, sn := range subnets {
		if sn == nil || len(sn.Subnet.IP) == 0 {
			continue
		}
		if sn.Subnet.IP.To4() != nil {
			if ipv4 == "" {
				ipv4 = ipNetString(sn.Subnet)
			}
			continue
		}
		ipv6 = append(ipv6, ipNetString(sn.Subnet))
	}
	return ipv4, ipv6
}

func (r *mqlScalewayVpcPrivateNetwork) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayVpcPrivateNetwork) vpc() (*mqlScalewayVpc, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	vpcs := rt.GetVpcs()
	if vpcs.Error != nil {
		return nil, vpcs.Error
	}
	v, ok, err := lookupByID(r.MqlRuntime, vpcs.Data, r.cacheVpcID, func(v *mqlScalewayVpc) string { return v.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return v, nil
}

func (r *mqlScalewayVpcPrivateNetwork) instanceServers() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	servers := rt.GetInstanceServers()
	if servers.Error != nil {
		return nil, servers.Error
	}
	return filterList(servers.Data, func(s *mqlScalewayInstanceServer) bool {
		return slices.Contains(s.cachePrivateNetworkIDs, r.Id.Data)
	}), nil
}

func (r *mqlScalewayVpcPrivateNetwork) gatewayNetworks() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	gws := rt.GetPublicGateways()
	if gws.Error != nil {
		return nil, gws.Error
	}
	out := []any{}
	for _, g := range gws.Data {
		gns := g.(*mqlScalewayVpcPublicGateway).GetGatewayNetworks()
		if gns.Error != nil {
			return nil, gns.Error
		}
		out = append(out, filterList(gns.Data, func(gn *mqlScalewayVpcGatewayNetwork) bool {
			return gn.cachePrivateNetworkID == r.Id.Data
		})...)
	}
	return out, nil
}

// setPrivateNetwork resolves a Private Network reference through the
// once-listed Private Networks, marking the field null when it is unknown.
func setPrivateNetwork(runtime *plugin.Runtime, field *plugin.TValue[*mqlScalewayVpcPrivateNetwork], id string) (*mqlScalewayVpcPrivateNetwork, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	pns := rt.GetPrivateNetworks()
	if pns.Error != nil {
		return nil, pns.Error
	}
	pn, ok, err := lookupByID(runtime, pns.Data, id, func(pn *mqlScalewayVpcPrivateNetwork) string { return pn.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pn, nil
}

func (r *mqlScalewayInstanceServer) privateNetworks() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	pns := rt.GetPrivateNetworks()
	if pns.Error != nil {
		return nil, pns.Error
	}
	return pickIndexed(r.MqlRuntime, pns.Data, r.cachePrivateNetworkIDs, func(pn *mqlScalewayVpcPrivateNetwork) string { return pn.Id.Data })
}

// ---- Public Gateways ----

type mqlScalewayVpcPublicGatewayInternal struct {
	cacheProjectID string
	rawNetworks    []*vpcgw.GatewayNetwork
}

func (r *mqlScaleway) publicGateways() ([]any, error) {
	api := vpcgw.NewAPI(conn(r.MqlRuntime).Client())
	org := conn(r.MqlRuntime).OrganizationID()
	gws, err := listAllZones(r.MqlRuntime, api.Zones(), permVPCGatewayReadOnly, func(z scw.Zone) ([]*vpcgw.Gateway, error) {
		resp, err := api.ListGateways(&vpcgw.ListGatewaysRequest{
			Zone:           z,
			OrganizationID: &org,
			IncludeLegacy:  scw.BoolPtr(true),
		}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Gateways, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(gws))
	for _, g := range gws {
		if g == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.vpc.publicGateway", gatewayArgs(g))
		if err != nil {
			return nil, err
		}
		mg := res.(*mqlScalewayVpcPublicGateway)
		mg.cacheProjectID = g.ProjectID
		mg.rawNetworks = g.GatewayNetworks
		out = append(out, res)
	}
	return out, nil
}

func gatewayArgs(g *vpcgw.Gateway) map[string]*llx.RawData {
	ipAddress := ""
	if g.IPv4 != nil {
		ipAddress = ipString(g.IPv4.Address)
	}
	ranges := make([]string, 0, len(g.BastionAllowedIPs))
	world := false
	for _, n := range g.BastionAllowedIPs {
		ranges = append(ranges, ipNetString(n))
		world = world || isWorldRange(n)
	}
	return map[string]*llx.RawData{
		"__id":                  llx.StringData("scaleway.vpc.publicGateway/" + string(g.Zone) + "/" + g.ID),
		"id":                    llx.StringData(g.ID),
		"name":                  llx.StringData(g.Name),
		"zone":                  llx.StringData(string(g.Zone)),
		"type":                  llx.StringData(g.Type),
		"status":                llx.StringData(enumString(g.Status)),
		"tags":                  llx.ArrayData(tagsToAny(g.Tags), types.String),
		"ipAddress":             llx.StringData(ipAddress),
		"bastionEnabled":        llx.BoolData(g.BastionEnabled),
		"bastionPort":           llx.IntData(int64(g.BastionPort)),
		"allowedIpRanges":       llx.ArrayData(strsToAny(ranges), types.String),
		"bastionOpenToInternet": llx.BoolData(g.BastionEnabled && world),
		"smtpEnabled":           llx.BoolData(g.SMTPEnabled),
		"version":               llx.StringData(strPtr(g.Version)),
		"canUpgradeTo":          llx.StringData(strPtr(g.CanUpgradeTo)),
		"createdAt":             llx.TimeDataPtr(g.CreatedAt),
		"updatedAt":             llx.TimeDataPtr(g.UpdatedAt),
	}
}

func (r *mqlScalewayVpcPublicGateway) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

type mqlScalewayVpcGatewayNetworkInternal struct {
	cacheGateway          *mqlScalewayVpcPublicGateway
	cachePrivateNetworkID string
}

func (r *mqlScalewayVpcPublicGateway) gatewayNetworks() ([]any, error) {
	out := make([]any, 0, len(r.rawNetworks))
	for _, gn := range r.rawNetworks {
		if gn == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.vpc.gatewayNetwork", gatewayNetworkArgs(gn))
		if err != nil {
			return nil, err
		}
		mgn := res.(*mqlScalewayVpcGatewayNetwork)
		mgn.cacheGateway = r
		mgn.cachePrivateNetworkID = gn.PrivateNetworkID
		out = append(out, res)
	}
	return out, nil
}

func gatewayNetworkArgs(gn *vpcgw.GatewayNetwork) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":              llx.StringData("scaleway.vpc.gatewayNetwork/" + string(gn.Zone) + "/" + gn.ID),
		"id":                llx.StringData(gn.ID),
		"zone":              llx.StringData(string(gn.Zone)),
		"status":            llx.StringData(enumString(gn.Status)),
		"masqueradeEnabled": llx.BoolData(gn.MasqueradeEnabled),
		"pushDefaultRoute":  llx.BoolData(gn.PushDefaultRoute),
		"macAddress":        llx.StringData(strPtr(gn.MacAddress)),
		"createdAt":         llx.TimeDataPtr(gn.CreatedAt),
		"updatedAt":         llx.TimeDataPtr(gn.UpdatedAt),
	}
}

func (r *mqlScalewayVpcGatewayNetwork) gateway() (*mqlScalewayVpcPublicGateway, error) {
	if r.cacheGateway == nil {
		r.Gateway.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheGateway, nil
}

func (r *mqlScalewayVpcGatewayNetwork) privateNetwork() (*mqlScalewayVpcPrivateNetwork, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	pns := rt.GetPrivateNetworks()
	if pns.Error != nil {
		return nil, pns.Error
	}
	pn, ok, err := lookupByID(r.MqlRuntime, pns.Data, r.cachePrivateNetworkID, func(pn *mqlScalewayVpcPrivateNetwork) string { return pn.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.PrivateNetwork.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pn, nil
}

// patRules reads the PAT rules of every listed gateway of the zone in one
// listing, shared by the zone's gateways, instead of one listing per gateway.
func (r *mqlScalewayVpcPublicGateway) patRules() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	zone := scw.Zone(r.Zone.Data)
	byGateway, err := rt.patRules.get(zone, func() (map[string][]*vpcgw.PatRule, error) {
		gws := rt.GetPublicGateways()
		if gws.Error != nil {
			return nil, gws.Error
		}
		ids := []string{}
		for _, g := range gws.Data {
			if gw := g.(*mqlScalewayVpcPublicGateway); gw.Zone.Data == r.Zone.Data {
				ids = append(ids, gw.Id.Data)
			}
		}
		if !slices.Contains(ids, r.Id.Data) {
			ids = append(ids, r.Id.Data)
		}
		api := vpcgw.NewAPI(conn(r.MqlRuntime).Client())
		resp, err := api.ListPatRules(&vpcgw.ListPatRulesRequest{Zone: zone, GatewayIDs: ids}, scw.WithAllPages())
		if err != nil {
			return nil, classifyError(err, permVPCGatewayReadOnly)
		}
		return groupBy(resp.PatRules, func(p *vpcgw.PatRule) string { return p.GatewayID }), nil
	})
	if err != nil {
		return nil, err
	}
	rules := byGateway[r.Id.Data]
	out := make([]any, 0, len(rules))
	for _, p := range rules {
		res, err := CreateResource(r.MqlRuntime, "scaleway.vpc.publicGateway.patRule", patRuleArgs(p))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func patRuleArgs(p *vpcgw.PatRule) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.vpc.publicGateway.patRule/" + string(p.Zone) + "/" + p.ID),
		"id":          llx.StringData(p.ID),
		"protocol":    llx.StringData(enumString(p.Protocol)),
		"publicPort":  llx.IntData(int64(p.PublicPort)),
		"privateIp":   llx.StringData(ipString(p.PrivateIP)),
		"privatePort": llx.IntData(int64(p.PrivatePort)),
		"createdAt":   llx.TimeDataPtr(p.CreatedAt),
		"updatedAt":   llx.TimeDataPtr(p.UpdatedAt),
	}
}

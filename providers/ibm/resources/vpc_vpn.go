// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/IBM/vpc-go-sdk/vpcv1"
	"github.com/go-openapi/strfmt"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// ---- VPN gateways ----

// vpnGateway is every VPN gateway variant (route and policy mode) read
// through its JSON form.
type vpnGateway struct {
	ID             string           `json:"id"`
	CRN            string           `json:"crn"`
	Name           string           `json:"name"`
	Mode           string           `json:"mode"`
	HealthState    string           `json:"health_state"`
	LifecycleState string           `json:"lifecycle_state"`
	CreatedAt      *strfmt.DateTime `json:"created_at"`
	Members        []struct {
		PublicIP *struct {
			Address string `json:"address"`
		} `json:"public_ip"`
	} `json:"members"`
	ResourceGroup *idRef `json:"resource_group"`
	Subnet        *idRef `json:"subnet"`
	VPC           *idRef `json:"vpc"`
}

// idRef is a reference read for its id only.
type idRef struct {
	ID string `json:"id"`
}

func (r *idRef) id() string {
	if r == nil {
		return ""
	}
	return r.ID
}

func vpnGatewayArgs(region string, g vpnGateway) map[string]*llx.RawData {
	ips := []string{}
	for _, m := range g.Members {
		if m.PublicIP != nil && m.PublicIP.Address != "" {
			ips = append(ips, m.PublicIP.Address)
		}
	}
	return map[string]*llx.RawData{
		"__id":           llx.StringData("ibm.vpc.vpnGateway/" + g.CRN),
		"id":             llx.StringData(g.ID),
		"crn":            llx.StringData(g.CRN),
		"name":           llx.StringData(g.Name),
		"region":         llx.StringData(region),
		"mode":           llx.StringData(g.Mode),
		"healthState":    llx.StringData(g.HealthState),
		"lifecycleState": llx.StringData(g.LifecycleState),
		"publicIps":      stringsData(ips),
		"createdAt":      dateTimeData(g.CreatedAt),
	}
}

type mqlIbmVpcVpnGatewayInternal struct {
	cacheResourceGroupID string
	cacheSubnetID        string
	cacheVpcID           string
}

func (r *mqlIbm) vpcVpnGateways() ([]any, error) {
	items, err := listAllRegions(r.MqlRuntime, "is.vpn.vpn.list", func(c *vpcv1.VpcV1) ([]vpcv1.VPNGatewayIntf, error) {
		pager, err := c.NewVPNGatewaysPager(&vpcv1.ListVPNGatewaysOptions{})
		if err != nil {
			return nil, err
		}
		return pager.GetAll()
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		var g vpnGateway
		if err := asJSON(it.item, &g); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "ibm.vpc.vpnGateway", vpnGatewayArgs(it.region, g))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlIbmVpcVpnGateway)
		m.cacheResourceGroupID = g.ResourceGroup.id()
		m.cacheSubnetID = g.Subnet.id()
		m.cacheVpcID = g.VPC.id()
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlIbmVpcVpnGateway) vpc() (*mqlIbmVpc, error) {
	return vpcByID(r.MqlRuntime, r.cacheVpcID, &r.Vpc)
}

func (r *mqlIbmVpcVpnGateway) subnet() (*mqlIbmVpcSubnet, error) {
	ns, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return resolveOne(&r.Subnet, ns.GetVpcSubnets(), r.cacheSubnetID, func(s *mqlIbmVpcSubnet) string { return s.Id.Data })
}

func (r *mqlIbmVpcVpnGateway) resourceGroup() (*mqlIbmResourceGroup, error) {
	return resourceGroupByID(r.MqlRuntime, r.cacheResourceGroupID, &r.ResourceGroup)
}

func (r *mqlIbmVpcVpnGateway) tags() ([]any, error) { return userTags(r.MqlRuntime, r.Crn.Data) }
func (r *mqlIbmVpcVpnGateway) accessTags() ([]any, error) {
	return accessTags(r.MqlRuntime, r.Crn.Data)
}

// ---- VPN gateway connections ----

// vpnConnection is every VPN gateway connection variant read through its
// JSON form. The pre-shared key is not read.
type vpnConnection struct {
	ID                 string           `json:"id"`
	Name               string           `json:"name"`
	Mode               string           `json:"mode"`
	Status             string           `json:"status"`
	AdminStateUp       *bool            `json:"admin_state_up"`
	AuthenticationMode string           `json:"authentication_mode"`
	EstablishMode      string           `json:"establish_mode"`
	CreatedAt          *strfmt.DateTime `json:"created_at"`
	DeadPeerDetection  *struct {
		Action string `json:"action"`
	} `json:"dead_peer_detection"`
	Peer *struct {
		Address string `json:"address"`
		Fqdn    string `json:"fqdn"`
	} `json:"peer"`
	IkePolicy   *idRef `json:"ike_policy"`
	IpsecPolicy *idRef `json:"ipsec_policy"`
}

func vpnConnectionArgs(gatewayCRN string, c vpnConnection) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                    llx.StringData("ibm.vpc.vpnGateway.connection/" + gatewayCRN + "/" + c.ID),
		"id":                      llx.StringData(c.ID),
		"name":                    llx.StringData(c.Name),
		"mode":                    llx.StringData(c.Mode),
		"status":                  llx.StringData(c.Status),
		"adminStateUp":            llx.BoolDataPtr(c.AdminStateUp),
		"authenticationMode":      llx.StringData(c.AuthenticationMode),
		"establishMode":           llx.StringData(c.EstablishMode),
		"peerAddress":             llx.StringData(""),
		"peerFqdn":                llx.StringData(""),
		"deadPeerDetectionAction": llx.NilData,
		"createdAt":               dateTimeData(c.CreatedAt),
	}
	if c.Peer != nil {
		args["peerAddress"] = llx.StringData(c.Peer.Address)
		args["peerFqdn"] = llx.StringData(c.Peer.Fqdn)
	}
	if c.DeadPeerDetection != nil {
		args["deadPeerDetectionAction"] = llx.StringData(c.DeadPeerDetection.Action)
	}
	return args
}

type mqlIbmVpcVpnGatewayConnectionInternal struct {
	cacheGateway       *mqlIbmVpcVpnGateway
	cacheIkePolicyID   string
	cacheIpsecPolicyID string
}

func (r *mqlIbmVpcVpnGateway) connections() ([]any, error) {
	client, err := vpcClientForRegion(r.MqlRuntime, r.Region.Data)
	if err != nil {
		return nil, err
	}
	pager, err := client.NewVPNGatewayConnectionsPager(&vpcv1.ListVPNGatewayConnectionsOptions{VPNGatewayID: &r.Id.Data})
	if err != nil {
		return nil, err
	}
	items, err := pager.GetAll()
	if err != nil {
		return nil, classifyError(err, "is.vpn.vpn.read")
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		var c vpnConnection
		if err := asJSON(it, &c); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "ibm.vpc.vpnGateway.connection", vpnConnectionArgs(r.Crn.Data, c))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlIbmVpcVpnGatewayConnection)
		m.cacheGateway = r
		m.cacheIkePolicyID = c.IkePolicy.id()
		m.cacheIpsecPolicyID = c.IpsecPolicy.id()
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlIbmVpcVpnGatewayConnection) vpnGateway() (*mqlIbmVpcVpnGateway, error) {
	if r.cacheGateway == nil {
		nullResource(&r.VpnGateway)
		return nil, nil
	}
	return r.cacheGateway, nil
}

func (r *mqlIbmVpcVpnGatewayConnection) ikePolicy() (*mqlIbmVpcIkePolicy, error) {
	ns, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return resolveOne(&r.IkePolicy, ns.GetVpcIkePolicies(), r.cacheIkePolicyID, func(p *mqlIbmVpcIkePolicy) string { return p.Id.Data })
}

func (r *mqlIbmVpcVpnGatewayConnection) ipsecPolicy() (*mqlIbmVpcIpsecPolicy, error) {
	ns, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return resolveOne(&r.IpsecPolicy, ns.GetVpcIpsecPolicies(), r.cacheIpsecPolicyID, func(p *mqlIbmVpcIpsecPolicy) string { return p.Id.Data })
}

// connectionsUsing returns the VPN gateway connections whose policy id, as
// policyID reads it, is id.
func connectionsUsing(runtime *plugin.Runtime, id string, policyID func(*mqlIbmVpcVpnGatewayConnection) string) ([]any, error) {
	ns, err := root(runtime)
	if err != nil {
		return nil, err
	}
	gateways := ns.GetVpcVpnGateways()
	if gateways.Error != nil {
		return nil, gateways.Error
	}
	out := []any{}
	for _, g := range gateways.Data {
		conns := g.(*mqlIbmVpcVpnGateway).GetConnections()
		if conns.Error != nil {
			return nil, conns.Error
		}
		for _, c := range conns.Data {
			if policyID(c.(*mqlIbmVpcVpnGatewayConnection)) == id {
				out = append(out, c)
			}
		}
	}
	return out, nil
}

// ---- IKE and IPsec policies ----

func intsData(in []int64) *llx.RawData {
	out := make([]any, 0, len(in))
	for _, v := range in {
		out = append(out, v)
	}
	return llx.ArrayData(out, types.Int)
}

func ikePolicyArgs(region string, p vpcv1.IkePolicy) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("ibm.vpc.ikePolicy/" + region + "/" + derefStr(p.ID)),
		"id":                       strData(p.ID),
		"name":                     strData(p.Name),
		"region":                   llx.StringData(region),
		"authenticationAlgorithms": stringsData(p.AuthenticationAlgorithms),
		"encryptionAlgorithms":     stringsData(p.EncryptionAlgorithms),
		"dhGroups":                 intsData(p.DhGroups),
		"ikeVersion":               intPtrData(p.IkeVersion),
		"keyLifetime":              intPtrData(p.KeyLifetime),
		"negotiationMode":          strData(p.NegotiationMode),
		"createdAt":                dateTimeData(p.CreatedAt),
	}
}

func ipsecPolicyArgs(region string, p vpcv1.IPsecPolicy) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("ibm.vpc.ipsecPolicy/" + region + "/" + derefStr(p.ID)),
		"id":                       strData(p.ID),
		"name":                     strData(p.Name),
		"region":                   llx.StringData(region),
		"authenticationAlgorithms": stringsData(p.AuthenticationAlgorithms),
		"encryptionAlgorithms":     stringsData(p.EncryptionAlgorithms),
		"pfsGroups":                stringsData(p.PfsGroups),
		"keyLifetime":              intPtrData(p.KeyLifetime),
		"encapsulationMode":        strData(p.EncapsulationMode),
		"transformProtocol":        strData(p.TransformProtocol),
		"createdAt":                dateTimeData(p.CreatedAt),
	}
}

type mqlIbmVpcIkePolicyInternal struct {
	cacheResourceGroupID string
}

func (r *mqlIbm) vpcIkePolicies() ([]any, error) {
	items, err := listAllRegions(r.MqlRuntime, "is.vpn.vpn.list", func(c *vpcv1.VpcV1) ([]vpcv1.IkePolicy, error) {
		pager, err := c.NewIkePoliciesPager(&vpcv1.ListIkePoliciesOptions{})
		if err != nil {
			return nil, err
		}
		return pager.GetAll()
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		res, err := CreateResource(r.MqlRuntime, "ibm.vpc.ikePolicy", ikePolicyArgs(it.region, it.item))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlIbmVpcIkePolicy)
		m.cacheResourceGroupID = resourceGroupID(it.item.ResourceGroup)
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlIbmVpcIkePolicy) resourceGroup() (*mqlIbmResourceGroup, error) {
	return resourceGroupByID(r.MqlRuntime, r.cacheResourceGroupID, &r.ResourceGroup)
}

func (r *mqlIbmVpcIkePolicy) connections() ([]any, error) {
	return connectionsUsing(r.MqlRuntime, r.Id.Data, func(c *mqlIbmVpcVpnGatewayConnection) string { return c.cacheIkePolicyID })
}

type mqlIbmVpcIpsecPolicyInternal struct {
	cacheResourceGroupID string
}

func (r *mqlIbm) vpcIpsecPolicies() ([]any, error) {
	items, err := listAllRegions(r.MqlRuntime, "is.vpn.vpn.list", func(c *vpcv1.VpcV1) ([]vpcv1.IPsecPolicy, error) {
		pager, err := c.NewIpsecPoliciesPager(&vpcv1.ListIpsecPoliciesOptions{})
		if err != nil {
			return nil, err
		}
		return pager.GetAll()
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		res, err := CreateResource(r.MqlRuntime, "ibm.vpc.ipsecPolicy", ipsecPolicyArgs(it.region, it.item))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlIbmVpcIpsecPolicy)
		m.cacheResourceGroupID = resourceGroupID(it.item.ResourceGroup)
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlIbmVpcIpsecPolicy) resourceGroup() (*mqlIbmResourceGroup, error) {
	return resourceGroupByID(r.MqlRuntime, r.cacheResourceGroupID, &r.ResourceGroup)
}

func (r *mqlIbmVpcIpsecPolicy) connections() ([]any, error) {
	return connectionsUsing(r.MqlRuntime, r.Id.Data, func(c *mqlIbmVpcVpnGatewayConnection) string { return c.cacheIpsecPolicyID })
}

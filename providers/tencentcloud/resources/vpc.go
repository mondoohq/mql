// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"sync"

	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func vpcClient(runtime *plugin.Runtime, region string) (*vpc.Client, error) {
	return runtime.Connection.(*connection.TencentcloudConnection).VPC(region)
}

func vpcRoot(runtime *plugin.Runtime) (*mqlTencentcloudVpc, error) {
	res, err := CreateResource(runtime, "tencentcloud.vpc", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudVpc), nil
}

type mqlTencentcloudVpcInternal struct {
	vpcIdx    idIndex[*mqlTencentcloudVpcVpc]
	subnetIdx idIndex[*mqlTencentcloudVpcSubnet]
	sgIdx     idIndex[*mqlTencentcloudVpcSecurityGroup]
	aclIdx    idIndex[*mqlTencentcloudVpcNetworkAcl]
	eipIdx    idIndex[*mqlTencentcloudVpcEip]

	routeTableIdx        idIndex[*mqlTencentcloudVpcRouteTable]
	natGatewayIdx        idIndex[*mqlTencentcloudVpcNatGateway]
	vpnGatewayIdx        idIndex[*mqlTencentcloudVpcVpnGateway]
	peeringConnectionIdx idIndex[*mqlTencentcloudVpcPeeringConnection]

	subnetsByVpc     multiIndex[*mqlTencentcloudVpcSubnet]
	flowLogsByVpc    multiIndex[*mqlTencentcloudVpcFlowLog]
	endpointsByVpc   multiIndex[*mqlTencentcloudVpcEndpoint]
	instancesByGroup multiIndex[*mqlTencentcloudCvmInstance]
}

func (r *mqlTencentcloudVpc) id() (string, error) {
	return "tencentcloud.vpc", nil
}

func vpcTags(tags []*vpc.Tag) *llx.RawData {
	return llx.MapData(tagMap(tags, func(t *vpc.Tag) (*string, *string) { return t.Key, t.Value }), types.String)
}

// listVpcResources lists one kind of VPC resource in every region in scope.
func listVpcResources[T any](runtime *plugin.Runtime, permission string,
	fetch func(*vpc.Client) ([]*T, error),
	create func(region string, item *T) (plugin.Resource, error),
) ([]any, error) {
	return perRegion(runtime, permission, func(region string) ([]any, error) {
		client, err := vpcClient(runtime, region)
		if err != nil {
			return nil, err
		}
		items, err := fetch(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(items))
		for _, it := range items {
			r, err := create(region, it)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
		return res, nil
	})
}

// ---- lookups through the cached lists ----

func vpcByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcVpc, error) {
	if id == "" {
		return nil, nil
	}
	root, err := vpcRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.vpcIdx.get(root.GetVpcs(), func(v *mqlTencentcloudVpcVpc) string { return v.VpcId.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

func subnetByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcSubnet, error) {
	if id == "" {
		return nil, nil
	}
	root, err := vpcRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.subnetIdx.get(root.GetSubnets(), func(s *mqlTencentcloudVpcSubnet) string { return s.SubnetId.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

func securityGroupsByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	res := []any{}
	if len(ids) == 0 {
		return res, nil
	}
	root, err := vpcRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.sgIdx.get(root.GetSecurityGroups(), func(s *mqlTencentcloudVpcSecurityGroup) string { return s.SecurityGroupId.Data })
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if sg, ok := idx[id]; ok {
			res = append(res, sg)
		}
	}
	return res, nil
}

func networkAclByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudVpcNetworkAcl, error) {
	if id == "" {
		return nil, nil
	}
	root, err := vpcRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.aclIdx.get(root.GetNetworkAcls(), func(a *mqlTencentcloudVpcNetworkAcl) string { return a.NetworkAclId.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

// ---- VPCs ----

func (r *mqlTencentcloudVpc) vpcs() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeVpcs", fetchVpcs, func(region string, v *vpc.Vpc) (plugin.Resource, error) {
		return CreateResource(r.MqlRuntime, "tencentcloud.vpc.vpc", vpcArgs(region, v))
	})
}

func vpcArgs(region string, v *vpc.Vpc) map[string]*llx.RawData {
	assistant := []any{}
	for _, a := range v.AssistantCidrSet {
		if a != nil && strVal(a.CidrBlock) != "" {
			assistant = append(assistant, *a.CidrBlock)
		}
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData("tencentcloud.vpc.vpc/" + region + "/" + strVal(v.VpcId)),
		"vpcId":            llx.StringDataPtr(v.VpcId),
		"name":             llx.StringDataPtr(v.VpcName),
		"region":           llx.StringData(region),
		"cidrBlock":        llx.StringDataPtr(v.CidrBlock),
		"ipv6CidrBlock":    llx.StringDataPtr(v.Ipv6CidrBlock),
		"assistantCidrs":   llx.ArrayData(assistant, types.String),
		"isDefault":        llx.BoolDataPtr(v.IsDefault),
		"multicastEnabled": llx.BoolDataPtr(v.EnableMulticast),
		"dnsServers":       llx.ArrayData(strSlice(v.DnsServerSet), types.String),
		"domainName":       llx.StringDataPtr(v.DomainName),
		"createdAt":        llx.TimeDataPtr(parseTencentTime(v.CreatedTime)),
		"tags":             vpcTags(v.TagSet),
	}
}

func (r *mqlTencentcloudVpcVpc) subnets() ([]any, error) {
	root, err := vpcRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.subnetsByVpc.lookup(root.GetSubnets(), func(s *mqlTencentcloudVpcSubnet) []string {
		return []string{s.cacheVpcID}
	}, r.VpcId.Data)
}

func (r *mqlTencentcloudVpcVpc) flowLogs() ([]any, error) {
	root, err := vpcRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.flowLogsByVpc.lookup(root.GetFlowLogs(), func(l *mqlTencentcloudVpcFlowLog) []string {
		return []string{l.cacheVpcID}
	}, r.VpcId.Data)
}

func (r *mqlTencentcloudVpcVpc) endpoints() ([]any, error) {
	root, err := vpcRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.endpointsByVpc.lookup(root.GetEndpoints(), func(e *mqlTencentcloudVpcEndpoint) []string {
		return []string{e.cacheVpcID}
	}, r.VpcId.Data)
}

// ---- subnets ----

type mqlTencentcloudVpcSubnetInternal struct {
	cacheVpcID        string
	cacheNetworkAclID string
	cacheRouteTableID string
}

func (r *mqlTencentcloudVpc) subnets() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeSubnets", fetchSubnets, func(region string, s *vpc.Subnet) (plugin.Resource, error) {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.subnet", subnetArgs(region, s))
		if err != nil {
			return nil, err
		}
		sub := res.(*mqlTencentcloudVpcSubnet)
		sub.cacheVpcID = strVal(s.VpcId)
		sub.cacheNetworkAclID = strVal(s.NetworkAclId)
		sub.cacheRouteTableID = strVal(s.RouteTableId)
		return sub, nil
	})
}

func subnetArgs(region string, s *vpc.Subnet) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData("tencentcloud.vpc.subnet/" + region + "/" + strVal(s.SubnetId)),
		"subnetId":         llx.StringDataPtr(s.SubnetId),
		"name":             llx.StringDataPtr(s.SubnetName),
		"region":           llx.StringData(region),
		"zone":             llx.StringDataPtr(s.Zone),
		"cidrBlock":        llx.StringDataPtr(s.CidrBlock),
		"ipv6CidrBlock":    llx.StringDataPtr(s.Ipv6CidrBlock),
		"isDefault":        llx.BoolDataPtr(s.IsDefault),
		"broadcastEnabled": llx.BoolDataPtr(s.EnableBroadcast),
		"availableIpCount": llx.IntData(u64Val(s.AvailableIpAddressCount)),
		"totalIpCount":     llx.IntData(u64Val(s.TotalIpAddressCount)),
		"createdAt":        llx.TimeDataPtr(parseTencentTime(s.CreatedTime)),
		"tags":             vpcTags(s.TagSet),
	}
}

func (r *mqlTencentcloudVpcSubnet) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudVpcSubnet) networkAcl() (*mqlTencentcloudVpcNetworkAcl, error) {
	a, err := networkAclByID(r.MqlRuntime, r.cacheNetworkAclID)
	if err != nil {
		return nil, err
	}
	if a == nil {
		r.NetworkAcl.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return a, nil
}

// ---- security groups ----

// The rules are built once from DescribeSecurityGroupPolicies; the answer
// itself is not kept.
type mqlTencentcloudVpcSecurityGroupInternal struct {
	lock    sync.Mutex
	ingress []any
	egress  []any
	fetched bool
}

func (r *mqlTencentcloudVpc) securityGroups() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeSecurityGroups", fetchSecurityGroups, func(region string, sg *vpc.SecurityGroup) (plugin.Resource, error) {
		return CreateResource(r.MqlRuntime, "tencentcloud.vpc.securityGroup", securityGroupArgs(region, sg))
	})
}

func securityGroupArgs(region string, sg *vpc.SecurityGroup) map[string]*llx.RawData {
	var projectID int64
	if p, err := strconv.ParseInt(strVal(sg.ProjectId), 10, 64); err == nil {
		projectID = p
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData("tencentcloud.vpc.securityGroup/" + region + "/" + strVal(sg.SecurityGroupId)),
		"securityGroupId": llx.StringDataPtr(sg.SecurityGroupId),
		"name":            llx.StringDataPtr(sg.SecurityGroupName),
		"description":     llx.StringDataPtr(sg.SecurityGroupDesc),
		"region":          llx.StringData(region),
		"projectId":       llx.IntData(projectID),
		"isDefault":       llx.BoolDataPtr(sg.IsDefault),
		"createdAt":       llx.TimeDataPtr(parseTencentTime(sg.CreatedTime)),
		"updatedAt":       llx.TimeDataPtr(parseTencentTime(sg.UpdateTime)),
		"tags":            vpcTags(sg.TagSet),
	}
}

// fetchRules reads the group's rules once and builds both directions;
// ingressRules and egressRules share the answer.
func (r *mqlTencentcloudVpcSecurityGroup) fetchRules() (ingress, egress []any, err error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.fetched {
		return r.ingress, r.egress, nil
	}
	client, err := vpcClient(r.MqlRuntime, r.Region.Data)
	if err != nil {
		return nil, nil, err
	}
	set, err := fetchSecurityGroupPolicies(client, r.SecurityGroupId.Data)
	if err != nil {
		return nil, nil, classifyError(err, "vpc:DescribeSecurityGroupPolicies")
	}
	ingress, egress = []any{}, []any{}
	if set != nil {
		if ingress, err = r.rules("ingress", set.Ingress); err != nil {
			return nil, nil, err
		}
		if egress, err = r.rules("egress", set.Egress); err != nil {
			return nil, nil, err
		}
	}
	r.ingress, r.egress, r.fetched = ingress, egress, true
	return ingress, egress, nil
}

func (r *mqlTencentcloudVpcSecurityGroup) ingressRules() ([]any, error) {
	ingress, _, err := r.fetchRules()
	return ingress, err
}

func (r *mqlTencentcloudVpcSecurityGroup) egressRules() ([]any, error) {
	_, egress, err := r.fetchRules()
	return egress, err
}

// instances lists the CVM instances the security group is bound to, through
// the cached instance list.
func (r *mqlTencentcloudVpcSecurityGroup) instances() ([]any, error) {
	root, err := vpcRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cvm, err := cvmRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.instancesByGroup.lookup(cvm.GetInstances(), func(i *mqlTencentcloudCvmInstance) []string {
		return i.cacheSecurityGroupIDs
	}, r.SecurityGroupId.Data)
}

type mqlTencentcloudVpcSecurityGroupRuleInternal struct {
	cachePeerSecurityGroupID string
}

func (r *mqlTencentcloudVpcSecurityGroup) rules(direction string, policies []*vpc.SecurityGroupPolicy) ([]any, error) {
	res := make([]any, 0, len(policies))
	for i, p := range policies {
		if p == nil {
			continue
		}
		args := securityGroupRuleArgs(r.SecurityGroupId.Data, direction, i, p)
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.securityGroup.rule", args)
		if err != nil {
			return nil, err
		}
		rule := created.(*mqlTencentcloudVpcSecurityGroupRule)
		rule.cachePeerSecurityGroupID = strVal(p.SecurityGroupId)
		res = append(res, rule)
	}
	return res, nil
}

// securityGroupRuleArgs maps one rule. The position in the answer is the
// fallback index when the API leaves PolicyIndex out.
func securityGroupRuleArgs(sgID, direction string, pos int, p *vpc.SecurityGroupPolicy) map[string]*llx.RawData {
	index := int64(pos)
	if p.PolicyIndex != nil {
		index = *p.PolicyIndex
	}
	port := strVal(p.Port)
	var addressID, addressGroupID, serviceID, serviceGroupID *string
	if t := p.AddressTemplate; t != nil {
		addressID, addressGroupID = nonEmpty(t.AddressId), nonEmpty(t.AddressGroupId)
	}
	if t := p.ServiceTemplate; t != nil {
		serviceID, serviceGroupID = nonEmpty(t.ServiceId), nonEmpty(t.ServiceGroupId)
	}
	// A rule that matches an address template accepts whatever addresses
	// the template holds. They are not read, so whether the rule is open to
	// the internet is unknown.
	openToInternet := llx.BoolData(acceptsAnyAddress(strVal(p.Action), strVal(p.CidrBlock), strVal(p.Ipv6CidrBlock)))
	if addressID != nil || addressGroupID != nil {
		openToInternet = llx.NilData
	}
	return map[string]*llx.RawData{
		"__id":                   llx.StringData("tencentcloud.vpc.securityGroup.rule/" + sgID + "/" + direction + "/" + strconv.FormatInt(index, 10)),
		"direction":              llx.StringData(direction),
		"policyIndex":            llx.IntData(index),
		"protocol":               llx.StringDataPtr(p.Protocol),
		"port":                   llx.StringData(port),
		"portRanges":             llx.ArrayData(parsePortRanges(port), types.Dict),
		"cidrBlock":              llx.StringDataPtr(p.CidrBlock),
		"ipv6CidrBlock":          llx.StringDataPtr(p.Ipv6CidrBlock),
		"addressTemplateId":      llx.StringDataPtr(addressID),
		"addressTemplateGroupId": llx.StringDataPtr(addressGroupID),
		"serviceTemplateId":      llx.StringDataPtr(serviceID),
		"serviceTemplateGroupId": llx.StringDataPtr(serviceGroupID),
		"openToInternet":         openToInternet,
		"action":                 llx.StringDataPtr(p.Action),
		"description":            llx.StringDataPtr(p.PolicyDescription),
		"updatedAt":              llx.TimeDataPtr(parseTencentTime(p.ModifyTime)),
	}
}

func (r *mqlTencentcloudVpcSecurityGroupRule) peerSecurityGroup() (*mqlTencentcloudVpcSecurityGroup, error) {
	if r.cachePeerSecurityGroupID == "" {
		r.PeerSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	groups, err := securityGroupsByID(r.MqlRuntime, []string{r.cachePeerSecurityGroupID})
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		r.PeerSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return groups[0].(*mqlTencentcloudVpcSecurityGroup), nil
}

// ---- network ACLs ----

type mqlTencentcloudVpcNetworkAclInternal struct {
	cacheVpcID     string
	cacheSubnetIDs []string
}

func (r *mqlTencentcloudVpc) networkAcls() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeNetworkAcls", fetchNetworkAcls, func(region string, a *vpc.NetworkAcl) (plugin.Resource, error) {
		aclID := strVal(a.NetworkAclId)
		ingress, err := networkAclEntries(r.MqlRuntime, aclID, "ingress", a.IngressEntries)
		if err != nil {
			return nil, err
		}
		egress, err := networkAclEntries(r.MqlRuntime, aclID, "egress", a.EgressEntries)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.networkAcl", map[string]*llx.RawData{
			"__id":           llx.StringData("tencentcloud.vpc.networkAcl/" + region + "/" + aclID),
			"networkAclId":   llx.StringData(aclID),
			"name":           llx.StringDataPtr(a.NetworkAclName),
			"region":         llx.StringData(region),
			"type":           llx.StringDataPtr(a.NetworkAclType),
			"createdAt":      llx.TimeDataPtr(parseTencentTime(a.CreatedTime)),
			"tags":           vpcTags(a.TagSet),
			"ingressEntries": llx.ArrayData(ingress, types.Resource("tencentcloud.vpc.networkAcl.entry")),
			"egressEntries":  llx.ArrayData(egress, types.Resource("tencentcloud.vpc.networkAcl.entry")),
		})
		if err != nil {
			return nil, err
		}
		acl := res.(*mqlTencentcloudVpcNetworkAcl)
		acl.cacheVpcID = strVal(a.VpcId)
		for _, s := range a.SubnetSet {
			if s != nil && strVal(s.SubnetId) != "" {
				acl.cacheSubnetIDs = append(acl.cacheSubnetIDs, *s.SubnetId)
			}
		}
		return acl, nil
	})
}

func networkAclEntries(runtime *plugin.Runtime, aclID, direction string, entries []*vpc.NetworkAclEntry) ([]any, error) {
	res := make([]any, 0, len(entries))
	for i, e := range entries {
		if e == nil {
			continue
		}
		entry, err := CreateResource(runtime, "tencentcloud.vpc.networkAcl.entry", networkAclEntryArgs(aclID, direction, i, e))
		if err != nil {
			return nil, err
		}
		res = append(res, entry)
	}
	return res, nil
}

func networkAclEntryArgs(aclID, direction string, pos int, e *vpc.NetworkAclEntry) map[string]*llx.RawData {
	port := strVal(e.Port)
	priority := int64(pos)
	if e.Priority != nil {
		priority = *e.Priority
	}
	return map[string]*llx.RawData{
		// The position keeps the id unique when entries share a priority.
		"__id":           llx.StringData("tencentcloud.vpc.networkAcl.entry/" + aclID + "/" + direction + "/" + strconv.Itoa(pos)),
		"direction":      llx.StringData(direction),
		"priority":       llx.IntData(priority),
		"protocol":       llx.StringDataPtr(e.Protocol),
		"port":           llx.StringData(port),
		"portRanges":     llx.ArrayData(parsePortRanges(port), types.Dict),
		"cidrBlock":      llx.StringDataPtr(e.CidrBlock),
		"ipv6CidrBlock":  llx.StringDataPtr(e.Ipv6CidrBlock),
		"openToInternet": llx.BoolData(acceptsAnyAddress(strVal(e.Action), strVal(e.CidrBlock), strVal(e.Ipv6CidrBlock))),
		"action":         llx.StringDataPtr(e.Action),
		"description":    llx.StringDataPtr(e.Description),
		"updatedAt":      llx.TimeDataPtr(parseTencentTime(e.ModifyTime)),
	}
}

func (r *mqlTencentcloudVpcNetworkAcl) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudVpcNetworkAcl) subnets() ([]any, error) {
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

// ---- elastic IPs ----

type mqlTencentcloudVpcEipInternal struct {
	cacheInstanceID string
}

func (r *mqlTencentcloudVpc) eips() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeAddresses", fetchAddresses, func(region string, a *vpc.Address) (plugin.Resource, error) {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.eip", eipArgs(region, a))
		if err != nil {
			return nil, err
		}
		eip := res.(*mqlTencentcloudVpcEip)
		if strVal(a.InstanceType) == "CVM" {
			eip.cacheInstanceID = strVal(a.InstanceId)
		}
		return eip, nil
	})
}

func eipArgs(region string, a *vpc.Address) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                    llx.StringData("tencentcloud.vpc.eip/" + region + "/" + strVal(a.AddressId)),
		"addressId":               llx.StringDataPtr(a.AddressId),
		"name":                    llx.StringDataPtr(a.AddressName),
		"region":                  llx.StringData(region),
		"publicIp":                llx.StringDataPtr(a.AddressIp),
		"privateIp":               llx.StringDataPtr(a.PrivateAddressIp),
		"status":                  llx.StringDataPtr(a.AddressStatus),
		"type":                    llx.StringDataPtr(a.AddressType),
		"boundResourceType":       llx.StringDataPtr(a.InstanceType),
		"internetServiceProvider": llx.StringDataPtr(a.InternetServiceProvider),
		"internetChargeType":      llx.StringDataPtr(a.InternetChargeType),
		"bandwidth":               llx.IntData(u64Val(a.Bandwidth)),
		"blocked":                 llx.BoolDataPtr(a.IsBlocked),
		"createdAt":               llx.TimeDataPtr(parseTencentTime(a.CreatedTime)),
		"tags":                    vpcTags(a.TagSet),
	}
}

func (r *mqlTencentcloudVpcEip) instance() (*mqlTencentcloudCvmInstance, error) {
	if r.cacheInstanceID == "" {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	inst, err := instanceByID(r.MqlRuntime, r.cacheInstanceID)
	if err != nil {
		return nil, err
	}
	if inst == nil {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return inst, nil
}

// ---- endpoints ----

type mqlTencentcloudVpcEndpointInternal struct {
	cacheVpcID            string
	cacheSubnetID         string
	cacheSecurityGroupIDs []string
}

func (r *mqlTencentcloudVpc) endpoints() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeVpcEndPoint", fetchEndpoints, func(region string, e *vpc.EndPoint) (plugin.Resource, error) {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.endpoint", endpointArgs(region, e))
		if err != nil {
			return nil, err
		}
		ep := res.(*mqlTencentcloudVpcEndpoint)
		ep.cacheVpcID = strVal(e.VpcId)
		ep.cacheSubnetID = strVal(e.SubnetId)
		for _, sg := range e.GroupSet {
			if id := strVal(sg); id != "" {
				ep.cacheSecurityGroupIDs = append(ep.cacheSecurityGroupIDs, id)
			}
		}
		return ep, nil
	})
}

func endpointArgs(region string, e *vpc.EndPoint) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                      llx.StringData("tencentcloud.vpc.endpoint/" + region + "/" + strVal(e.EndPointId)),
		"endpointId":                llx.StringDataPtr(e.EndPointId),
		"name":                      llx.StringDataPtr(e.EndPointName),
		"region":                    llx.StringData(region),
		"state":                     llx.StringDataPtr(e.State),
		"ownerAppId":                llx.StringDataPtr(e.EndPointOwner),
		"vip":                       llx.StringDataPtr(e.EndPointVip),
		"serviceId":                 llx.StringDataPtr(e.EndPointServiceId),
		"serviceName":               llx.StringDataPtr(e.ServiceName),
		"serviceVip":                llx.StringDataPtr(e.ServiceVip),
		"deletionProtectionEnabled": llx.BoolDataPtr(e.TerminationProtection),
		"trafficProtectionEnabled":  llx.BoolDataPtr(e.TrafficProtection),
		"createdAt":                 llx.TimeDataPtr(parseTencentTime(e.CreateTime)),
		"tags":                      vpcTags(e.TagSet),
	}
}

func (r *mqlTencentcloudVpcEndpoint) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudVpcEndpoint) subnet() (*mqlTencentcloudVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudVpcEndpoint) securityGroups() ([]any, error) {
	return securityGroupsByID(r.MqlRuntime, r.cacheSecurityGroupIDs)
}

func initTencentcloudVpcEndpoint(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.endpoint", args, vpcList(runtime, (*mqlTencentcloudVpc).GetEndpoints),
		selector[*mqlTencentcloudVpcEndpoint]{"endpointId", func(e *mqlTencentcloudVpcEndpoint) any { return e.EndpointId.Data }},
	)
}

// ---- flow logs ----

type mqlTencentcloudVpcFlowLogInternal struct {
	cacheVpcID string
}

func (r *mqlTencentcloudVpc) flowLogs() ([]any, error) {
	return listVpcResources(r.MqlRuntime, "vpc:DescribeFlowLogs", fetchFlowLogs, func(region string, f *vpc.FlowLog) (plugin.Resource, error) {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.vpc.flowLog", flowLogArgs(region, f))
		if err != nil {
			return nil, err
		}
		fl := res.(*mqlTencentcloudVpcFlowLog)
		fl.cacheVpcID = strVal(f.VpcId)
		return fl, nil
	})
}

func flowLogArgs(region string, f *vpc.FlowLog) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("tencentcloud.vpc.flowLog/" + region + "/" + strVal(f.FlowLogId)),
		"flowLogId":    llx.StringDataPtr(f.FlowLogId),
		"name":         llx.StringDataPtr(f.FlowLogName),
		"description":  llx.StringDataPtr(f.FlowLogDescription),
		"region":       llx.StringData(region),
		"resourceType": llx.StringDataPtr(f.ResourceType),
		"resourceId":   llx.StringDataPtr(f.ResourceId),
		"trafficType":  llx.StringDataPtr(f.TrafficType),
		"enabled":      llx.BoolDataPtr(f.Enable),
		"storageType":  llx.StringDataPtr(f.StorageType),
		"cloudLogId":   llx.StringDataPtr(f.CloudLogId),
		"createdAt":    llx.TimeDataPtr(parseTencentTime(f.CreatedTime)),
		"tags":         vpcTags(f.TagSet),
	}
}

// subnet resolves the captured subnet of a flow log whose resourceType is
// SUBNET; any other flow log has none.
func (r *mqlTencentcloudVpcFlowLog) subnet() (*mqlTencentcloudVpcSubnet, error) {
	if r.ResourceType.Data != "SUBNET" {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	s, err := subnetByID(r.MqlRuntime, r.ResourceId.Data)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudVpcFlowLog) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

// ---- inits: lookups by ID through the cached lists ----

// vpcList adapts one of the cached VPC lists to selectFromList.
func vpcList(runtime *plugin.Runtime, get func(*mqlTencentcloudVpc) *plugin.TValue[[]any]) func() ([]any, error) {
	return func() ([]any, error) {
		root, err := vpcRoot(runtime)
		if err != nil {
			return nil, err
		}
		return listOf(get(root))
	}
}

func initTencentcloudVpcVpc(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.vpc", args, vpcList(runtime, (*mqlTencentcloudVpc).GetVpcs),
		selector[*mqlTencentcloudVpcVpc]{"vpcId", func(v *mqlTencentcloudVpcVpc) any { return v.VpcId.Data }},
	)
}

func initTencentcloudVpcSubnet(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.subnet", args, vpcList(runtime, (*mqlTencentcloudVpc).GetSubnets),
		selector[*mqlTencentcloudVpcSubnet]{"subnetId", func(s *mqlTencentcloudVpcSubnet) any { return s.SubnetId.Data }},
	)
}

func initTencentcloudVpcSecurityGroup(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.securityGroup", args, vpcList(runtime, (*mqlTencentcloudVpc).GetSecurityGroups),
		selector[*mqlTencentcloudVpcSecurityGroup]{"securityGroupId", func(s *mqlTencentcloudVpcSecurityGroup) any { return s.SecurityGroupId.Data }},
	)
}

func initTencentcloudVpcNetworkAcl(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.networkAcl", args, vpcList(runtime, (*mqlTencentcloudVpc).GetNetworkAcls),
		selector[*mqlTencentcloudVpcNetworkAcl]{"networkAclId", func(a *mqlTencentcloudVpcNetworkAcl) any { return a.NetworkAclId.Data }},
	)
}

func initTencentcloudVpcEip(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.eip", args, vpcList(runtime, (*mqlTencentcloudVpc).GetEips),
		selector[*mqlTencentcloudVpcEip]{"addressId", func(e *mqlTencentcloudVpcEip) any { return e.AddressId.Data }},
		selector[*mqlTencentcloudVpcEip]{"publicIp", func(e *mqlTencentcloudVpcEip) any { return e.PublicIp.Data }},
	)
}

func initTencentcloudVpcFlowLog(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.vpc.flowLog", args, vpcList(runtime, (*mqlTencentcloudVpc).GetFlowLogs),
		selector[*mqlTencentcloudVpcFlowLog]{"flowLogId", func(f *mqlTencentcloudVpcFlowLog) any { return f.FlowLogId.Data }},
	)
}

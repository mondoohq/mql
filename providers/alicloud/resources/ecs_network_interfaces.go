// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	ecsclient "github.com/alibabacloud-go/ecs-20140526/v7/client"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// ecsNetworkInterfacePageSize is the page size used when enumerating network
// interfaces. DescribeNetworkInterfaces accepts 10 to 500.
const ecsNetworkInterfacePageSize = 100

type ecsNetworkInterface = ecsclient.DescribeNetworkInterfacesResponseBodyNetworkInterfaceSetsNetworkInterfaceSet

// mqlAlicloudEcsNetworkInterfaceInternal caches the identifiers the reference
// accessors of a network interface resolve.
type mqlAlicloudEcsNetworkInterfaceInternal struct {
	cacheRegion           string
	cacheInstanceID       string
	cacheVpcID            string
	cacheVswitchID        string
	cacheResourceGroupID  string
	cacheSecurityGroupIDs []string
	cacheEipAllocationIDs []string
}

// appendUnique appends a non-empty value that the list does not hold yet.
func appendUnique(list []string, v *string) []string {
	if v == nil || *v == "" || slices.Contains(list, *v) {
		return list
	}
	return append(list, *v)
}

// ecsNetworkInterfacePrivateIps lists the private IPv4 addresses assigned to
// the interface, in the order the API lists them and without repeats.
func ecsNetworkInterfacePrivateIps(nic *ecsNetworkInterface) []string {
	res := []string{}
	if nic.PrivateIpSets == nil {
		return res
	}
	for _, set := range nic.PrivateIpSets.PrivateIpSet {
		if set != nil {
			res = appendUnique(res, set.PrivateIpAddress)
		}
	}
	return res
}

// ecsNetworkInterfaceIpv6Addresses lists the IPv6 addresses assigned to the
// interface, in the order the API lists them and without repeats.
func ecsNetworkInterfaceIpv6Addresses(nic *ecsNetworkInterface) []string {
	res := []string{}
	if nic.Ipv6Sets == nil {
		return res
	}
	for _, set := range nic.Ipv6Sets.Ipv6Set {
		if set != nil {
			res = appendUnique(res, set.Ipv6Address)
		}
	}
	return res
}

// ecsNetworkInterfacePublicIps collects the public IP addresses associated
// with the interface and the allocation IDs of the elastic IP addresses behind
// them: first the address of the interface itself, then the one of each
// private IP address.
func ecsNetworkInterfacePublicIps(nic *ecsNetworkInterface) (addresses, allocationIDs []string) {
	addresses, allocationIDs = []string{}, []string{}
	if nic.AssociatedPublicIp != nil {
		addresses = appendUnique(addresses, nic.AssociatedPublicIp.PublicIpAddress)
		allocationIDs = appendUnique(allocationIDs, nic.AssociatedPublicIp.AllocationId)
	}
	if nic.PrivateIpSets == nil {
		return addresses, allocationIDs
	}
	for _, set := range nic.PrivateIpSets.PrivateIpSet {
		if set == nil || set.AssociatedPublicIp == nil {
			continue
		}
		addresses = appendUnique(addresses, set.AssociatedPublicIp.PublicIpAddress)
		allocationIDs = appendUnique(allocationIDs, set.AssociatedPublicIp.AllocationId)
	}
	return addresses, allocationIDs
}

// ecsNetworkInterfaceTagsToMap flattens the interface tag list into a string map.
func ecsNetworkInterfaceTagsToMap(nic *ecsNetworkInterface) map[string]any {
	out := map[string]any{}
	if nic.Tags == nil {
		return out
	}
	for _, t := range nic.Tags.Tag {
		if t == nil || t.TagKey == nil {
			continue
		}
		out[*t.TagKey] = strDeref(t.TagValue)
	}
	return out
}

// ecsNetworkInterfaceArgs builds the resource arguments for one interface
// returned by DescribeNetworkInterfaces. A value the record leaves out stays
// null, so deleteOnRelease and serviceManaged never read false for an
// interface that did not report them.
func ecsNetworkInterfaceArgs(region string, nic *ecsNetworkInterface) map[string]*llx.RawData {
	publicIp := llx.NilData
	if nic.AssociatedPublicIp != nil && strDeref(nic.AssociatedPublicIp.PublicIpAddress) != "" {
		publicIp = llx.StringDataPtr(nic.AssociatedPublicIp.PublicIpAddress)
	}
	publicIps, _ := ecsNetworkInterfacePublicIps(nic)

	return map[string]*llx.RawData{
		"__id":               llx.StringData(region + "/" + strDeref(nic.NetworkInterfaceId)),
		"networkInterfaceId": llx.StringDataPtr(nic.NetworkInterfaceId),
		"name":               llx.StringDataPtr(nic.NetworkInterfaceName),
		"description":        llx.StringDataPtr(nic.Description),
		"regionId":           llx.StringData(region),
		"zoneId":             llx.StringDataPtr(nic.ZoneId),
		"type":               llx.StringDataPtr(nic.Type),
		"status":             llx.StringDataPtr(nic.Status),
		"macAddress":         llx.StringDataPtr(nic.MacAddress),
		"privateIpAddress":   llx.StringDataPtr(nic.PrivateIpAddress),
		"privateIpAddresses": llx.ArrayData(llx.TArr2Raw(ecsNetworkInterfacePrivateIps(nic)), types.String),
		"ipv6Addresses":      llx.ArrayData(llx.TArr2Raw(ecsNetworkInterfaceIpv6Addresses(nic)), types.String),
		"publicIpAddress":    publicIp,
		"publicIpAddresses":  llx.ArrayData(llx.TArr2Raw(publicIps), types.String),
		"deleteOnRelease":    llx.BoolDataPtr(nic.DeleteOnRelease),
		"serviceManaged":     llx.BoolDataPtr(nic.ServiceManaged),
		"serviceId":          llx.IntDataPtr(nic.ServiceID),
		"ownerId":            llx.StringDataPtr(nic.OwnerId),
		"createdAt":          llx.TimeDataPtr(parseEcsTime(nic.CreationTime)),
		"tags":               llx.MapData(ecsNetworkInterfaceTagsToMap(nic), types.String),
	}
}

// newEcsNetworkInterface maps one DescribeNetworkInterfaces item to a resource.
func newEcsNetworkInterface(runtime *plugin.Runtime, region string, nic *ecsNetworkInterface) (*mqlAlicloudEcsNetworkInterface, error) {
	resource, err := CreateResource(runtime, "alicloud.ecs.networkInterface", ecsNetworkInterfaceArgs(region, nic))
	if err != nil {
		return nil, err
	}
	mqlNic := resource.(*mqlAlicloudEcsNetworkInterface)
	mqlNic.cacheRegion = region
	mqlNic.cacheInstanceID = strDeref(nic.InstanceId)
	mqlNic.cacheVpcID = strDeref(nic.VpcId)
	mqlNic.cacheVswitchID = strDeref(nic.VSwitchId)
	mqlNic.cacheResourceGroupID = strDeref(nic.ResourceGroupId)
	if nic.SecurityGroupIds != nil {
		for _, id := range nic.SecurityGroupIds.SecurityGroupId {
			mqlNic.cacheSecurityGroupIDs = appendUnique(mqlNic.cacheSecurityGroupIDs, id)
		}
	}
	_, mqlNic.cacheEipAllocationIDs = ecsNetworkInterfacePublicIps(nic)
	return mqlNic, nil
}

func (r *mqlAlicloudEcs) networkInterfaces() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("ECS network interface", "ecs:DescribeNetworkInterfaces")
	for _, region := range regions {
		nics, err := ecsNetworkInterfacesInRegion(r.MqlRuntime, conn, region)
		if err != nil {
			if err := sweep.failed(region, err); err != nil {
				return nil, err
			}
			continue
		}
		sweep.answered(region)
		res = append(res, nics...)
	}
	return sweep.result(res, &r.NetworkInterfaces)
}

// ecsNetworkInterfacesInRegion lists every network interface in one region and
// maps each to an alicloud.ecs.networkInterface resource.
func ecsNetworkInterfacesInRegion(runtime *plugin.Runtime, conn *connection.AlicloudConnection, region string) ([]any, error) {
	client, err := conn.EcsClient(region)
	if err != nil {
		return nil, err
	}

	nics, err := modelStudioTokenList(func(token *string) ([]*ecsNetworkInterface, *string, error) {
		resp, err := client.DescribeNetworkInterfaces(&ecsclient.DescribeNetworkInterfacesRequest{
			RegionId:   &region,
			MaxResults: int32Ptr(ecsNetworkInterfacePageSize),
			NextToken:  token,
		})
		if err != nil {
			return nil, nil, err
		}
		if resp == nil || resp.Body == nil {
			return nil, nil, nil
		}
		if resp.Body.NetworkInterfaceSets == nil {
			return nil, resp.Body.NextToken, nil
		}
		return resp.Body.NetworkInterfaceSets.NetworkInterfaceSet, resp.Body.NextToken, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(nics))
	for _, nic := range nics {
		if nic == nil {
			continue
		}
		mqlNic, err := newEcsNetworkInterface(runtime, region, nic)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlNic)
	}
	return res, nil
}

func (r *mqlAlicloudEcsNetworkInterface) id() (string, error) {
	return r.RegionId.Data + "/" + r.NetworkInterfaceId.Data, nil
}

// instance resolves the instance the interface is attached to. The account's
// instance listing is read first, so that a query over every interface costs
// one walk; only an instance the listing left out is looked up on its own.
func (r *mqlAlicloudEcsNetworkInterface) instance() (*mqlAlicloudEcsInstance, error) {
	if r.cacheInstanceID == "" {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ecs, err := ecsResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if instances := ecs.GetInstances(); instances.Error != nil {
		return nil, instances.Error
	}
	return resolveEcsInstance(r.MqlRuntime, r.cacheRegion, r.cacheInstanceID)
}

// securityGroups picks the interface's security groups out of the account's
// security group listing. A group the listing does not hold is left out.
func (r *mqlAlicloudEcsNetworkInterface) securityGroups() ([]any, error) {
	if len(r.cacheSecurityGroupIDs) == 0 {
		return []any{}, nil
	}
	ecs, err := ecsResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups := ecs.GetSecurityGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	return ecsSecurityGroupsWithIDs(groups.Data, r.cacheRegion, r.cacheSecurityGroupIDs), nil
}

// ecsSecurityGroupsWithIDs picks the security groups of one region that have
// one of the given IDs, in the order the IDs are given.
func ecsSecurityGroupsWithIDs(groups []any, region string, ids []string) []any {
	res := []any{}
	for _, id := range ids {
		for _, entry := range groups {
			sg, ok := entry.(*mqlAlicloudEcsSecuritygroup)
			if ok && sg.RegionId.Data == region && sg.SecurityGroupId.Data == id {
				res = append(res, sg)
				break
			}
		}
	}
	return res
}

// eips picks the elastic IP addresses associated with the interface out of the
// account's EIP listing.
func (r *mqlAlicloudEcsNetworkInterface) eips() ([]any, error) {
	if len(r.cacheEipAllocationIDs) == 0 {
		return []any{}, nil
	}
	vpc, err := CreateResource(r.MqlRuntime, "alicloud.vpc", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	eips := vpc.(*mqlAlicloudVpc).GetEipAddresses()
	if eips.Error != nil {
		return nil, eips.Error
	}
	return vpcEipAddressesWithIDs(eips.Data, r.cacheRegion, r.cacheEipAllocationIDs), nil
}

// vpcEipAddressesWithIDs picks the elastic IP addresses of one region that
// have one of the given allocation IDs, in the order the IDs are given.
func vpcEipAddressesWithIDs(eips []any, region string, allocationIDs []string) []any {
	res := []any{}
	for _, id := range allocationIDs {
		for _, entry := range eips {
			eip, ok := entry.(*mqlAlicloudVpcEipAddress)
			if ok && eip.cacheRegion == region && eip.AllocationId.Data == id {
				res = append(res, eip)
				break
			}
		}
	}
	return res
}

// vpc resolves the VPC the interface belongs to.
func (r *mqlAlicloudEcsNetworkInterface) vpc() (*mqlAlicloudVpcNetwork, error) {
	if r.cacheVpcID == "" {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVpcNetwork(r.MqlRuntime, r.cacheRegion, r.cacheVpcID)
}

// vswitch resolves the vSwitch the interface belongs to.
func (r *mqlAlicloudEcsNetworkInterface) vswitch() (*mqlAlicloudVpcVswitch, error) {
	if r.cacheVswitchID == "" {
		r.Vswitch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVpcVswitch(r.MqlRuntime, r.cacheRegion, r.cacheVswitchID)
}

// networkInterfaces lists the interfaces attached to this instance, resolved
// out of the account-wide interface listing so a query over every instance
// costs one walk rather than one call per instance.
func (r *mqlAlicloudEcsInstance) networkInterfaces() ([]any, error) {
	ecs, err := ecsResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	nics := ecs.GetNetworkInterfaces()
	if nics.Error != nil {
		return nil, nics.Error
	}
	return ecsNetworkInterfacesAttachedTo(nics.Data, r.RegionId.Data, r.InstanceId.Data), nil
}

// ecsNetworkInterfacesAttachedTo picks the interfaces of one region that are
// attached to the given instance.
func ecsNetworkInterfacesAttachedTo(nics []any, region, instanceID string) []any {
	res := []any{}
	if instanceID == "" {
		return res
	}
	for _, entry := range nics {
		nic, ok := entry.(*mqlAlicloudEcsNetworkInterface)
		if ok && nic.cacheRegion == region && nic.cacheInstanceID == instanceID {
			res = append(res, nic)
		}
	}
	return res
}

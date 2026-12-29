// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"
)

func (f *fakeAPI) vpcClient(t *testing.T) *vpc.Client {
	t.Helper()
	c, err := vpc.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", f.profile())
	require.NoError(t, err)
	return c
}

func TestFetchVpcsSendsStringPaging(t *testing.T) {
	// Synthetic: Vpc shape from the VPC data types
	// (https://www.tencentcloud.com/document/api/215/15824). DescribeVpcs
	// takes Offset and Limit as strings.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeVpcs", action)
		assert.Equal(t, "0", params["Offset"])
		assert.Equal(t, "100", params["Limit"])
		return `{"TotalCount":1,"VpcSet":[{"VpcName":"prod","VpcId":"vpc-example1","CidrBlock":"10.0.0.0/16","IsDefault":false,
			"EnableMulticast":false,"CreatedTime":"2023-01-01 00:00:00","DnsServerSet":["183.60.83.19","183.60.82.98"],
			"AssistantCidrSet":[{"VpcId":"vpc-example1","CidrBlock":"172.16.0.0/16","AssistantType":0}],
			"TagSet":[{"Key":"env","Value":"prod"}]}],"RequestId":"r"}`
	})
	vpcs, err := fetchVpcs(api.vpcClient(t))
	require.NoError(t, err)
	require.Len(t, vpcs, 1)
	args := vpcArgs("ap-guangzhou", vpcs[0])
	assert.Equal(t, "10.0.0.0/16", args["cidrBlock"].Value)
	assert.Equal(t, []any{"172.16.0.0/16"}, args["assistantCidrs"].Value)
	assert.Equal(t, []any{"183.60.83.19", "183.60.82.98"}, args["dnsServers"].Value)
	assert.Equal(t, false, args["isDefault"].Value)
}

func TestFetchSecurityGroupPolicies(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/215/15804
	// (DescribeSecurityGroupPolicies): SSH open to the internet, RDP from a
	// private range, a rule that references another security group, and a
	// rule that matches an IP address template and a port template group.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeSecurityGroupPolicies", action)
		assert.Equal(t, "sg-web", params["SecurityGroupId"])
		return `{"SecurityGroupPolicySet":{"Version":"3",
			"Ingress":[
				{"PolicyIndex":0,"Protocol":"TCP","Port":"22","CidrBlock":"0.0.0.0/0","Action":"ACCEPT","PolicyDescription":"ssh","ModifyTime":"2024-01-01 00:00:00"},
				{"PolicyIndex":1,"Protocol":"TCP","Port":"3389","CidrBlock":"10.0.0.0/8","Action":"ACCEPT"},
				{"PolicyIndex":2,"Protocol":"ALL","Port":"ALL","SecurityGroupId":"sg-lb","Action":"ACCEPT"},
				{"PolicyIndex":3,"AddressTemplate":{"AddressId":"ipm-example1","AddressGroupId":""},"ServiceTemplate":{"ServiceGroupId":"ppmg-example1"},"Action":"ACCEPT"}],
			"Egress":[{"PolicyIndex":0,"Protocol":"ALL","Port":"ALL","CidrBlock":"0.0.0.0/0","Action":"ACCEPT"}]},
			"RequestId":"r"}`
	})
	set, err := fetchSecurityGroupPolicies(api.vpcClient(t), "sg-web")
	require.NoError(t, err)
	require.Len(t, set.Ingress, 4)

	ssh := securityGroupRuleArgs("sg-web", "ingress", 0, set.Ingress[0])
	assert.Equal(t, true, ssh["openToInternet"].Value)
	assert.Equal(t, []any{rng(22, 22)}, ssh["portRanges"].Value)
	assert.Equal(t, "tencentcloud.vpc.securityGroup.rule/sg-web/ingress/0", ssh["__id"].Value)

	rdp := securityGroupRuleArgs("sg-web", "ingress", 1, set.Ingress[1])
	assert.Equal(t, false, rdp["openToInternet"].Value)

	peer := securityGroupRuleArgs("sg-web", "ingress", 2, set.Ingress[2])
	assert.Equal(t, false, peer["openToInternet"].Value, "a group reference is not internet-wide")
	assert.Equal(t, []any{rng(0, 65535)}, peer["portRanges"].Value)
	assert.Nil(t, peer["addressTemplateId"].Value, "no template is null, not an empty ID")

	tmpl := securityGroupRuleArgs("sg-web", "ingress", 3, set.Ingress[3])
	assert.Equal(t, "ipm-example1", tmpl["addressTemplateId"].Value)
	assert.Nil(t, tmpl["addressTemplateGroupId"].Value, "an empty group ID is null")
	assert.Nil(t, tmpl["serviceTemplateId"].Value)
	assert.Equal(t, "ppmg-example1", tmpl["serviceTemplateGroupId"].Value)
	assert.Nil(t, tmpl["openToInternet"].Value, "the template's addresses are not read, so openness is unknown")
	assert.Equal(t, []any{}, tmpl["portRanges"].Value)

	egress := securityGroupRuleArgs("sg-web", "egress", 0, set.Egress[0])
	assert.NotEqual(t, ssh["__id"].Value, egress["__id"].Value, "the same index in both directions is two rules")
}

func TestSecurityGroupRuleArgsWithoutPolicyIndex(t *testing.T) {
	// Synthetic: rules without PolicyIndex fall back to their position, so
	// two such rules never share an id; no target showed this.
	a := securityGroupRuleArgs("sg-x", "ingress", 0, &vpc.SecurityGroupPolicy{Port: strPtr("80")})
	b := securityGroupRuleArgs("sg-x", "ingress", 1, &vpc.SecurityGroupPolicy{Port: strPtr("443")})
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
}

func TestFetchNetworkAcls(t *testing.T) {
	// Synthetic: NetworkAcl and NetworkAclEntry shapes from the VPC data
	// types (https://www.tencentcloud.com/document/api/215/15824).
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeNetworkAcls", action)
		return `{"TotalCount":1,"NetworkAclSet":[{"VpcId":"vpc-example1","NetworkAclId":"acl-12345678","NetworkAclName":"edge",
			"CreatedTime":"2023-01-01 00:00:00","SubnetSet":[{"SubnetId":"subnet-example1"}],"NetworkAclType":"TRIPLE",
			"IngressEntries":[
				{"Protocol":"TCP","Port":"80-443","CidrBlock":"0.0.0.0/0","Action":"ACCEPT","Priority":1},
				{"Protocol":"ALL","Port":"ALL","CidrBlock":"0.0.0.0/0","Action":"DROP","Priority":1}],
			"EgressEntries":[]}],"RequestId":"r"}`
	})
	acls, err := fetchNetworkAcls(api.vpcClient(t))
	require.NoError(t, err)
	require.Len(t, acls, 1)
	acl := acls[0]
	web := networkAclEntryArgs("acl-12345678", "ingress", 0, acl.IngressEntries[0])
	assert.Equal(t, true, web["openToInternet"].Value)
	assert.Equal(t, []any{rng(80, 443)}, web["portRanges"].Value)

	deny := networkAclEntryArgs("acl-12345678", "ingress", 1, acl.IngressEntries[1])
	assert.Equal(t, false, deny["openToInternet"].Value)
	assert.NotEqual(t, web["__id"].Value, deny["__id"].Value, "entries sharing a priority keep distinct ids")
}

func TestFetchAddresses(t *testing.T) {
	// Synthetic: Address shape from the VPC data types
	// (https://www.tencentcloud.com/document/api/215/15824).
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeAddresses", action)
		return `{"TotalCount":2,"AddressSet":[
			{"AddressId":"eip-example1","AddressName":"web","AddressStatus":"BIND","AddressIp":"203.0.113.10","InstanceId":"ins-example1",
			 "InstanceType":"CVM","AddressType":"EIP","IsBlocked":false,"Bandwidth":10,"InternetServiceProvider":"BGP","CreatedTime":"2023-01-01T00:00:00Z"},
			{"AddressId":"eip-unbound","AddressStatus":"UNBIND","AddressIp":"203.0.113.11","IsBlocked":true}],"RequestId":"r"}`
	})
	addrs, err := fetchAddresses(api.vpcClient(t))
	require.NoError(t, err)
	require.Len(t, addrs, 2)
	bound := eipArgs("ap-guangzhou", addrs[0])
	assert.Equal(t, "203.0.113.10", bound["publicIp"].Value)
	assert.Equal(t, "CVM", bound["boundResourceType"].Value)
	assert.Equal(t, int64(10), bound["bandwidth"].Value)

	unbound := eipArgs("ap-guangzhou", addrs[1])
	assert.Equal(t, true, unbound["blocked"].Value)
}

func TestFetchFlowLogs(t *testing.T) {
	// Synthetic: FlowLog shape from the VPC data types
	// (https://www.tencentcloud.com/document/api/215/15824).
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeFlowLogs", action)
		return `{"TotalNum":1,"FlowLog":[{"VpcId":"vpc-example1","FlowLogId":"fl-example1","FlowLogName":"all","ResourceType":"VPC",
			"ResourceId":"vpc-example1","TrafficType":"ALL","CloudLogId":"a1b2c3","Enable":true,"StorageType":"cls","CreatedTime":"2023-01-01 00:00:00"}],
			"RequestId":"r"}`
	})
	logs, err := fetchFlowLogs(api.vpcClient(t))
	require.NoError(t, err)
	require.Len(t, logs, 1)
	args := flowLogArgs("ap-guangzhou", logs[0])
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "ALL", args["trafficType"].Value)
}

func TestFetchEndpoints(t *testing.T) {
	// Synthetic: EndPoint shape from the SDK model vpc/v20170312.EndPoint. The
	// API answers for one IP version per request; no target showed this.
	answer := func(v6 string) func(string, map[string]any) string {
		return func(action string, params map[string]any) string {
			require.Equal(t, "DescribeVpcEndPoint", action)
			if params["IpAddressType"] == "Ipv6" {
				return v6
			}
			return `{"TotalCount":1,"EndPointSet":[{"EndPointId":"vpce-1","EndPointName":"db","VpcId":"vpc-1","SubnetId":"subnet-1",
				"State":"PENDING","EndPointServiceId":"vpcsvc-1","EndPointVip":"10.0.0.8","ServiceVip":"10.9.0.8",
				"TerminationProtection":true,"TrafficProtection":false,"CreateTime":"2024-01-01 00:00:00"}],"RequestId":"r"}`
		}
	}

	t.Run("both IP versions, without duplicates", func(t *testing.T) {
		api := newFakeAPI(t, answer(`{"TotalCount":2,"EndPointSet":[{"EndPointId":"vpce-1"},{"EndPointId":"vpce-6"}],"RequestId":"r"}`))
		eps, err := fetchEndpoints(api.vpcClient(t))
		require.NoError(t, err)
		require.Len(t, eps, 2)
		assert.Equal(t, "vpce-6", *eps[1].EndPointId)

		args := endpointArgs("ap-guangzhou", eps[0])
		assert.Equal(t, "PENDING", args["state"].Value)
		assert.Equal(t, "10.0.0.8", args["vip"].Value)
		assert.Equal(t, "10.9.0.8", args["serviceVip"].Value)
		assert.Equal(t, true, args["deletionProtectionEnabled"].Value)
		assert.Equal(t, false, args["trafficProtectionEnabled"].Value)

		bare := endpointArgs("ap-guangzhou", eps[1])
		assert.Nil(t, bare["deletionProtectionEnabled"].Value, "unreported protection is null, not off")
	})

	t.Run("a refused IPv6 request keeps the IPv4 endpoints", func(t *testing.T) {
		api := newFakeAPI(t, answer(`{"Error":{"Code":"InvalidParameterValue","Message":"IpAddressType"},"RequestId":"r"}`))
		eps, err := fetchEndpoints(api.vpcClient(t))
		require.NoError(t, err)
		require.Len(t, eps, 1)
	})
}

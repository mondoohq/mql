// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/rs/zerolog/log"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"
)

// strPage formats an offset or limit for the VPC listings that take them as
// strings.
func strPage(v uint64) *string {
	return common.StringPtr(strconv.FormatUint(v, 10))
}

func fetchVpcs(c *vpc.Client) ([]*vpc.Vpc, error) {
	return pageAll(regionalPageSize, func(v *vpc.Vpc) string { return strVal(v.VpcId) },
		func(page, size uint64) ([]*vpc.Vpc, uint64, error) {
			req := vpc.NewDescribeVpcsRequest()
			req.Offset, req.Limit = strPage(offsetPage(page, size)), strPage(size)
			resp, err := c.DescribeVpcs(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.VpcSet), u64(resp.Response.TotalCount), nil
		})
}

func fetchSubnets(c *vpc.Client) ([]*vpc.Subnet, error) {
	return pageAll(regionalPageSize, func(s *vpc.Subnet) string { return strVal(s.SubnetId) },
		func(page, size uint64) ([]*vpc.Subnet, uint64, error) {
			req := vpc.NewDescribeSubnetsRequest()
			req.Offset, req.Limit = strPage(offsetPage(page, size)), strPage(size)
			resp, err := c.DescribeSubnets(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.SubnetSet), u64(resp.Response.TotalCount), nil
		})
}

func fetchSecurityGroups(c *vpc.Client) ([]*vpc.SecurityGroup, error) {
	return pageAll(regionalPageSize, func(s *vpc.SecurityGroup) string { return strVal(s.SecurityGroupId) },
		func(page, size uint64) ([]*vpc.SecurityGroup, uint64, error) {
			req := vpc.NewDescribeSecurityGroupsRequest()
			req.Offset, req.Limit = strPage(offsetPage(page, size)), strPage(size)
			resp, err := c.DescribeSecurityGroups(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.SecurityGroupSet), u64(resp.Response.TotalCount), nil
		})
}

func fetchSecurityGroupPolicies(c *vpc.Client, sgID string) (*vpc.SecurityGroupPolicySet, error) {
	req := vpc.NewDescribeSecurityGroupPoliciesRequest()
	req.SecurityGroupId = common.StringPtr(sgID)
	resp, err := c.DescribeSecurityGroupPolicies(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	return resp.Response.SecurityGroupPolicySet, nil
}

func fetchNetworkAcls(c *vpc.Client) ([]*vpc.NetworkAcl, error) {
	return pageAll(regionalPageSize, func(a *vpc.NetworkAcl) string { return strVal(a.NetworkAclId) },
		func(page, size uint64) ([]*vpc.NetworkAcl, uint64, error) {
			req := vpc.NewDescribeNetworkAclsRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeNetworkAcls(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.NetworkAclSet), u64(resp.Response.TotalCount), nil
		})
}

func fetchAddresses(c *vpc.Client) ([]*vpc.Address, error) {
	return pageAll(regionalPageSize, func(a *vpc.Address) string { return strVal(a.AddressId) },
		func(page, size uint64) ([]*vpc.Address, uint64, error) {
			req := vpc.NewDescribeAddressesRequest()
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			resp, err := c.DescribeAddresses(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.AddressSet), i64(resp.Response.TotalCount), nil
		})
}

// fetchEndpoints lists the Private Link endpoints of a region.
// DescribeVpcEndPoint answers for one IP version at a time and defaults to
// IPv4, so the IPv6 endpoints take a second walk. The IPv4 list is kept when
// that second walk fails, for example in a region without IPv6 endpoints.
func fetchEndpoints(c *vpc.Client) ([]*vpc.EndPoint, error) {
	res, err := fetchEndpointsByIPVersion(c, "Ipv4")
	if err != nil {
		return nil, err
	}
	v6, err := fetchEndpointsByIPVersion(c, "Ipv6")
	if err != nil {
		log.Warn().Err(err).Str("region", c.GetRegion()).
			Msg("tencentcloud> could not list IPv6 endpoints, results are partial")
		return res, nil
	}
	seen := make(map[string]struct{}, len(res))
	for _, e := range res {
		seen[strVal(e.EndPointId)] = struct{}{}
	}
	for _, e := range v6 {
		if _, dup := seen[strVal(e.EndPointId)]; !dup {
			res = append(res, e)
		}
	}
	return res, nil
}

func fetchEndpointsByIPVersion(c *vpc.Client, ipVersion string) ([]*vpc.EndPoint, error) {
	return pageAll(regionalPageSize, func(e *vpc.EndPoint) string { return strVal(e.EndPointId) },
		func(page, size uint64) ([]*vpc.EndPoint, uint64, error) {
			req := vpc.NewDescribeVpcEndPointRequest()
			req.IpAddressType = common.StringPtr(ipVersion)
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeVpcEndPoint(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.EndPointSet), u64(resp.Response.TotalCount), nil
		})
}

func fetchFlowLogs(c *vpc.Client) ([]*vpc.FlowLog, error) {
	return pageAll(regionalPageSize, func(f *vpc.FlowLog) string { return strVal(f.FlowLogId) },
		func(page, size uint64) ([]*vpc.FlowLog, uint64, error) {
			req := vpc.NewDescribeFlowLogsRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeFlowLogs(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.FlowLog), u64(resp.Response.TotalNum), nil
		})
}

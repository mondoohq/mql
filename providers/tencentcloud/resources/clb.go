// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	clb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/clb/v20180317"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func fetchLoadBalancers(c *clb.Client) ([]*clb.LoadBalancer, error) {
	return pageAll(regionalPageSize, func(lb *clb.LoadBalancer) string { return strVal(lb.LoadBalancerId) },
		func(page, size uint64) ([]*clb.LoadBalancer, uint64, error) {
			req := clb.NewDescribeLoadBalancersRequest()
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			resp, err := c.DescribeLoadBalancers(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.LoadBalancerSet), u64(resp.Response.TotalCount), nil
		})
}

func fetchListeners(c *clb.Client, lbID string) ([]*clb.Listener, error) {
	req := clb.NewDescribeListenersRequest()
	req.LoadBalancerId = common.StringPtr(lbID)
	resp, err := c.DescribeListeners(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	return nonNil(resp.Response.Listeners), nil
}

func (r *mqlTencentcloudClb) id() (string, error) {
	return "tencentcloud.clb", nil
}

type mqlTencentcloudClbInternal struct {
	lbIdx idIndex[*mqlTencentcloudClbLoadBalancer]
}

// loadBalancerByID looks a load balancer up in the cached list. It returns nil
// for an empty ID and for a load balancer outside the regions in scope.
func loadBalancerByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudClbLoadBalancer, error) {
	if id == "" {
		return nil, nil
	}
	res, err := CreateResource(runtime, "tencentcloud.clb", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := res.(*mqlTencentcloudClb)
	idx, err := root.lbIdx.get(root.GetLoadBalancers(), func(l *mqlTencentcloudClbLoadBalancer) string { return l.LoadBalancerId.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

type mqlTencentcloudClbLoadBalancerInternal struct {
	cacheVpcID            string
	cacheSubnetID         string
	cacheSecurityGroupIDs []string
}

func (r *mqlTencentcloudClb) loadBalancers() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "clb:DescribeLoadBalancers", func(region string) ([]any, error) {
		client, err := conn.CLB(region)
		if err != nil {
			return nil, err
		}
		lbs, err := fetchLoadBalancers(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(lbs))
		for _, lb := range lbs {
			created, err := CreateResource(r.MqlRuntime, "tencentcloud.clb.loadBalancer", loadBalancerArgs(region, lb))
			if err != nil {
				return nil, err
			}
			mlb := created.(*mqlTencentcloudClbLoadBalancer)
			mlb.cacheVpcID = strVal(lb.VpcId)
			mlb.cacheSubnetID = strVal(lb.SubnetId)
			for _, sg := range lb.SecureGroups {
				if sg != nil && *sg != "" {
					mlb.cacheSecurityGroupIDs = append(mlb.cacheSecurityGroupIDs, *sg)
				}
			}
			res = append(res, mlb)
		}
		return res, nil
	})
}

// clbStatus names the documented Status codes: 0 while the load balancer is
// being created, 1 once it runs. An undocumented code is reported as its
// number.
func clbStatus(v *uint64) string {
	if v == nil {
		return ""
	}
	switch *v {
	case 0:
		return "creating"
	case 1:
		return "running"
	}
	return strconv.FormatUint(*v, 10)
}

func loadBalancerArgs(region string, lb *clb.LoadBalancer) map[string]*llx.RawData {
	networkType := strVal(lb.LoadBalancerType)
	return map[string]*llx.RawData{
		"__id":             llx.StringData("tencentcloud.clb.loadBalancer/" + region + "/" + strVal(lb.LoadBalancerId)),
		"loadBalancerId":   llx.StringDataPtr(lb.LoadBalancerId),
		"name":             llx.StringDataPtr(lb.LoadBalancerName),
		"region":           llx.StringData(region),
		"networkType":      llx.StringData(networkType),
		"public":           llx.BoolData(networkType == "OPEN"),
		"vips":             llx.ArrayData(strSlice(lb.LoadBalancerVips), types.String),
		"ipv6Address":      llx.StringDataPtr(lb.AddressIPv6),
		"domain":           llx.StringDataPtr(lb.LoadBalancerDomain),
		"addressIpVersion": llx.StringDataPtr(lb.AddressIPVersion),
		"status":           llx.StringData(clbStatus(lb.Status)),
		"passToTarget":     llx.BoolDataPtr(lb.LoadBalancerPassToTarget),
		"loggingEnabled":   llx.BoolData(strVal(lb.LogSetId) != "" && strVal(lb.LogTopicId) != ""),
		"blocked":          llx.BoolDataPtr(lb.IsBlock),
		"projectId":        llx.IntData(u64Val(lb.ProjectId)),
		"createdAt":        llx.TimeDataPtr(parseTencentTime(lb.CreateTime)),
		"tags":             llx.MapData(tagMap(lb.Tags, func(t *clb.TagInfo) (*string, *string) { return t.TagKey, t.TagValue }), types.String),
	}
}

func (r *mqlTencentcloudClbLoadBalancer) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudClbLoadBalancer) subnet() (*mqlTencentcloudVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudClbLoadBalancer) securityGroups() ([]any, error) {
	return securityGroupsByID(r.MqlRuntime, r.cacheSecurityGroupIDs)
}

type mqlTencentcloudClbListenerInternal struct {
	cacheCertificateID string
}

func (r *mqlTencentcloudClbLoadBalancer) listeners() ([]any, error) {
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).CLB(r.Region.Data)
	if err != nil {
		return nil, err
	}
	listeners, err := fetchListeners(client, r.LoadBalancerId.Data)
	if err != nil {
		return nil, classifyError(err, "clb:DescribeListeners")
	}
	res := make([]any, 0, len(listeners))
	for _, l := range listeners {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.clb.listener", listenerArgs(l))
		if err != nil {
			return nil, err
		}
		ml := created.(*mqlTencentcloudClbListener)
		if l.Certificate != nil {
			ml.cacheCertificateID = strVal(l.Certificate.CertId)
		}
		res = append(res, ml)
	}
	return res, nil
}

func listenerArgs(l *clb.Listener) map[string]*llx.RawData {
	var sslMode string
	if l.Certificate != nil {
		sslMode = strVal(l.Certificate.SSLMode)
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData("tencentcloud.clb.listener/" + strVal(l.ListenerId)),
		"listenerId": llx.StringDataPtr(l.ListenerId),
		"name":       llx.StringDataPtr(l.ListenerName),
		"protocol":   llx.StringDataPtr(l.Protocol),
		"port":       llx.IntDataPtr(l.Port),
		"endPort":    llx.IntData(i64Val(l.EndPort)),
		"sslMode":    llx.StringData(sslMode),
		"sniEnabled": llx.BoolData(i64Val(l.SniSwitch) == 1),
		"createdAt":  llx.TimeDataPtr(parseTencentTime(l.CreateTime)),
	}
}

func (r *mqlTencentcloudClbListener) certificate() (*mqlTencentcloudSslCertificate, error) {
	c, err := sslCertificateByID(r.MqlRuntime, r.cacheCertificateID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, nil
}

// initTencentcloudClbLoadBalancer resolves a load balancer by loadBalancerId
// through the cached load balancer list.
func initTencentcloudClbLoadBalancer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.clb.loadBalancer", args,
		rootList(runtime, "tencentcloud.clb", (*mqlTencentcloudClb).GetLoadBalancers),
		selector[*mqlTencentcloudClbLoadBalancer]{"loadBalancerId", func(l *mqlTencentcloudClbLoadBalancer) any { return l.LoadBalancerId.Data }},
	)
}

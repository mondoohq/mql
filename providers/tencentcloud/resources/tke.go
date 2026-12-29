// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tke "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/tke/v20180525"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func fetchTkeClusters(c *tke.Client) ([]*tke.Cluster, error) {
	return pageAll(regionalPageSize, func(cl *tke.Cluster) string { return strVal(cl.ClusterId) },
		func(page, size uint64) ([]*tke.Cluster, uint64, error) {
			req := tke.NewDescribeClustersRequest()
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			resp, err := c.DescribeClusters(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.Clusters), i64(resp.Response.TotalCount), nil
		})
}

// fetchTkeEndpoints reads where the API server listens. It is the endpoint
// API, not the cluster security API, which also returns credentials.
func fetchTkeEndpoints(c *tke.Client, clusterID string) (*tke.DescribeClusterEndpointsResponseParams, error) {
	req := tke.NewDescribeClusterEndpointsRequest()
	req.ClusterId = common.StringPtr(clusterID)
	resp, err := c.DescribeClusterEndpoints(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

func (r *mqlTencentcloudTke) id() (string, error) {
	return "tencentcloud.tke", nil
}

type mqlTencentcloudTkeClusterInternal struct {
	cacheVpcID               string
	cacheCoreSecurityGroupID string
	cacheLoadBalancerID      string
	lock                     sync.Mutex
	endpoints                *tke.DescribeClusterEndpointsResponseParams
	epDone                   bool
}

func (r *mqlTencentcloudTke) clusters() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "tke:DescribeClusters", func(region string) ([]any, error) {
		client, err := conn.TKE(region)
		if err != nil {
			return nil, err
		}
		clusters, err := fetchTkeClusters(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(clusters))
		for _, cl := range clusters {
			created, err := CreateResource(r.MqlRuntime, "tencentcloud.tke.cluster", tkeClusterArgs(region, cl))
			if err != nil {
				return nil, err
			}
			c := created.(*mqlTencentcloudTkeCluster)
			if cl.ClusterNetworkSettings != nil {
				c.cacheVpcID = strVal(cl.ClusterNetworkSettings.VpcId)
			}
			c.cacheCoreSecurityGroupID = strVal(cl.MasterUSG)
			c.cacheLoadBalancerID = strVal(cl.ClbId)
			res = append(res, c)
		}
		return res, nil
	})
}

func tkeClusterArgs(region string, cl *tke.Cluster) map[string]*llx.RawData {
	var net tke.ClusterNetworkSettings
	if cl.ClusterNetworkSettings != nil {
		net = *cl.ClusterNetworkSettings
	}
	tags := map[string]any{}
	for _, spec := range cl.TagSpecification {
		if spec == nil {
			continue
		}
		for k, v := range tagMap(spec.Tags, func(t *tke.Tag) (*string, *string) { return t.Key, t.Value }) {
			tags[k] = v
		}
	}
	return map[string]*llx.RawData{
		"__id":                           llx.StringData("tencentcloud.tke.cluster/" + region + "/" + strVal(cl.ClusterId)),
		"clusterId":                      llx.StringDataPtr(cl.ClusterId),
		"name":                           llx.StringDataPtr(cl.ClusterName),
		"description":                    llx.StringDataPtr(cl.ClusterDescription),
		"region":                         llx.StringData(region),
		"clusterVersion":                 llx.StringDataPtr(cl.ClusterVersion),
		"clusterOs":                      llx.StringDataPtr(cl.ClusterOs),
		"deployType":                     llx.StringDataPtr(cl.ClusterType),
		"status":                         llx.StringDataPtr(cl.ClusterStatus),
		"nodeCount":                      llx.IntData(u64Val(cl.ClusterNodeNum)),
		"clusterLevel":                   llx.StringDataPtr(cl.ClusterLevel),
		"autoUpgradeClusterLevelEnabled": llx.BoolDataPtr(cl.AutoUpgradeClusterLevel),
		"deletionProtectionEnabled":      llx.BoolDataPtr(cl.DeletionProtection),
		"containerRuntime":               llx.StringDataPtr(cl.ContainerRuntime),
		"runtimeVersion":                 llx.StringDataPtr(cl.RuntimeVersion),
		"clusterCidr":                    llx.StringData(strVal(net.ClusterCIDR)),
		"serviceCidr":                    llx.StringData(strVal(net.ServiceCIDR)),
		"kubeProxyMode":                  llx.StringData(strVal(net.KubeProxyMode)),
		"projectId":                      llx.IntData(u64Val(cl.ProjectId)),
		"createdAt":                      llx.TimeDataPtr(parseTencentTime(cl.CreatedTime)),
		"tags":                           llx.MapData(tags, types.String),
	}
}

func (r *mqlTencentcloudTkeCluster) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudTkeCluster) fetchEndpoints() (*tke.DescribeClusterEndpointsResponseParams, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.epDone {
		return r.endpoints, nil
	}
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).TKE(r.Region.Data)
	if err != nil {
		return nil, err
	}
	ep, err := fetchTkeEndpoints(client, r.ClusterId.Data)
	if err != nil {
		return nil, classifyError(err, "tke:DescribeClusterEndpoints")
	}
	if ep == nil {
		ep = &tke.DescribeClusterEndpointsResponseParams{}
	}
	r.endpoints, r.epDone = ep, true
	return ep, nil
}

// tkePublicEndpoint returns the internet-facing address of the API server,
// preferring the IP address over the domain.
func tkePublicEndpoint(ep *tke.DescribeClusterEndpointsResponseParams) string {
	if v := strVal(ep.ClusterExternalEndpoint); v != "" {
		return v
	}
	return strVal(ep.ClusterExternalDomain)
}

func (r *mqlTencentcloudTkeCluster) clusterInternetEnabled() (bool, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return false, err
	}
	return tkePublicEndpoint(ep) != "", nil
}

func (r *mqlTencentcloudTkeCluster) publicEndpoint() (string, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return "", err
	}
	return tkePublicEndpoint(ep), nil
}

func (r *mqlTencentcloudTkeCluster) publicEndpointAllowedCidrs() ([]any, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return nil, err
	}
	return strSlice(ep.ClusterExternalACL), nil
}

func (r *mqlTencentcloudTkeCluster) clusterInternetSecurityGroup() (*mqlTencentcloudVpcSecurityGroup, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return nil, err
	}
	sgID := strVal(ep.SecurityGroup)
	if sgID == "" {
		r.ClusterInternetSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	groups, err := securityGroupsByID(r.MqlRuntime, []string{sgID})
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		r.ClusterInternetSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return groups[0].(*mqlTencentcloudVpcSecurityGroup), nil
}

func (r *mqlTencentcloudTkeCluster) clusterIntranetEnabled() (bool, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return false, err
	}
	return strVal(ep.ClusterIntranetEndpoint) != "" || strVal(ep.ClusterIntranetDomain) != "", nil
}

func (r *mqlTencentcloudTkeCluster) coreSecurityGroup() (*mqlTencentcloudVpcSecurityGroup, error) {
	var ids []string
	if r.cacheCoreSecurityGroupID != "" {
		ids = []string{r.cacheCoreSecurityGroupID}
	}
	groups, err := securityGroupsByID(r.MqlRuntime, ids)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		r.CoreSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return groups[0].(*mqlTencentcloudVpcSecurityGroup), nil
}

func (r *mqlTencentcloudTkeCluster) loadBalancer() (*mqlTencentcloudClbLoadBalancer, error) {
	lb, err := loadBalancerByID(r.MqlRuntime, r.cacheLoadBalancerID)
	if err != nil {
		return nil, err
	}
	if lb == nil {
		r.LoadBalancer.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return lb, nil
}

// initTencentcloudTkeCluster resolves a cluster by clusterId through the
// cached cluster list.
func initTencentcloudTkeCluster(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.tke.cluster", args,
		rootList(runtime, "tencentcloud.tke", (*mqlTencentcloudTke).GetClusters),
		selector[*mqlTencentcloudTkeCluster]{"clusterId", func(c *mqlTencentcloudTkeCluster) any { return c.ClusterId.Data }},
	)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// sasContainerClusterPageSize is the page size for
// DescribeGroupedContainerInstances, the API's own default.
const sasContainerClusterPageSize int32 = 20

// mqlAlicloudSasContainerClusterInternal keeps the cluster id needed to
// resolve the ACK cluster behind an ACK entry.
type mqlAlicloudSasContainerClusterInternal struct {
	cacheAckClusterID string
}

// containerClusters walks DescribeGroupedContainerInstances grouped by cluster.
// IncludeMulticloud selects the unified cluster directory, which is what
// returns the agent coverage, audit log, and vendor fields.
func (r *mqlAlicloudSas) containerClusters() ([]any, error) {
	client, ok, err := r.sasClient()
	if err != nil {
		return nil, err
	}
	if !ok {
		return []any{}, nil
	}

	res := []any{}
	for page := int32(1); ; page++ {
		resp, err := client.DescribeGroupedContainerInstances(&sasclient.DescribeGroupedContainerInstancesRequest{
			GroupField:        tea.String("clusterId"),
			IncludeMulticloud: tea.Bool(true),
			CurrentPage:       tea.Int32(page),
			PageSize:          tea.Int32(sasContainerClusterPageSize),
		})
		if err != nil {
			return nil, classifyAlicloudError(err, "yundun-sas:DescribeGroupedContainerInstances")
		}
		if resp == nil || resp.Body == nil {
			break
		}
		list := resp.Body.GroupedContainerInstanceList
		for _, c := range list {
			if c == nil || tea.StringValue(c.ClusterId) == "" {
				continue
			}
			resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.containerCluster", sasContainerClusterArgs(c))
			if err != nil {
				return nil, err
			}
			cluster := resource.(*mqlAlicloudSasContainerCluster)
			if sasIsAckCluster(c) {
				cluster.cacheAckClusterID = tea.StringValue(c.ClusterId)
			}
			res = append(res, cluster)
		}

		if sasContainerPagesDone(page, len(list), resp.Body.PageInfo) {
			break
		}
	}
	return res, nil
}

// sasContainerPagesDone reports whether the walk has reached the last page:
// the page came back empty or short, or the pages read so far cover the total.
func sasContainerPagesDone(page int32, pageLen int, info *sasclient.DescribeGroupedContainerInstancesResponseBodyPageInfo) bool {
	if pageLen == 0 || pageLen < int(sasContainerClusterPageSize) {
		return true
	}
	if info != nil && info.TotalCount != nil {
		return page*sasContainerClusterPageSize >= *info.TotalCount
	}
	return false
}

// sasIsAckCluster reports whether an entry is an Alibaba Cloud ACK cluster,
// whose Security Center cluster id is the ACK cluster id. A cluster onboarded
// from another cloud or self-managed has no ACK cluster behind it.
func sasIsAckCluster(c *sasclient.DescribeGroupedContainerInstancesResponseBodyGroupedContainerInstanceList) bool {
	if c == nil {
		return false
	}
	switch tea.StringValue(c.SourceType) {
	case "ACK":
		return true
	case "":
		// the historical directory leaves SourceType empty; fall back to the product
		return tea.StringValue(c.ClusterProduct) == "ACK"
	}
	return false
}

// sasContainerClusterArgs maps a cluster entry onto the resource fields.
// Absent counts stay null, so an unknown installedHostCount is not read as no
// host being covered.
func sasContainerClusterArgs(c *sasclient.DescribeGroupedContainerInstancesResponseBodyGroupedContainerInstanceList) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("alicloud.sas.containerCluster/" + tea.StringValue(c.ClusterId)),
		"clusterId":                llx.StringDataPtr(c.ClusterId),
		"name":                     llx.StringDataPtr(c.ClusterName),
		"clusterType":              llx.StringDataPtr(c.ClusterType),
		"state":                    llx.StringDataPtr(c.CusterState),
		"clusterKind":              llx.StringDataPtr(c.ClusterKind),
		"clusterProduct":           llx.StringDataPtr(c.ClusterProduct),
		"sourceType":               llx.StringDataPtr(c.SourceType),
		"vendor":                   llx.IntDataPtr(c.Vendor),
		"regionId":                 llx.StringDataPtr(c.RegionId),
		"providerAccountId":        llx.StringDataPtr(c.ProviderAccountId),
		"providerClusterId":        llx.StringDataPtr(c.ProviderClusterId),
		"providerRegionId":         llx.StringDataPtr(c.ProviderRegionId),
		"createTime":               llx.TimeDataPtr(epochAuto(c.CreateTime)),
		"agentInstallState":        llx.StringDataPtr(c.AgentInstallState),
		"agentInstallSupported":    llx.BoolDataPtr(c.AgentInstallSupported),
		"installUnsupportedReason": llx.StringDataPtr(c.InstallUnsupportedReason),
		"hostCount":                llx.IntDataPtr(c.HostCount),
		"installedHostCount":       llx.IntDataPtr(c.InstalledHostCount),
		"nodeCount":                llx.IntDataPtr(c.NodeCount),
		"auditLogStatus":           llx.StringDataPtr(c.AuditLogStatus),
		"auditLogSupport":          llx.StringDataPtr(c.AuditLogSupport),
		"riskAssessmentState":      llx.StringDataPtr(c.RiskAssessmentState),
		"riskStatus":               llx.StringDataPtr(c.RiskStatus),
		"riskLevel":                llx.StringDataPtr(c.RiskLevel),
		"vulCount":                 llx.IntDataPtr(c.VulCount),
		"alarmCount":               llx.IntDataPtr(c.AlarmCount),
		"baselineCheckCount":       llx.IntDataPtr(c.HcCount),
	}
}

func (r *mqlAlicloudSasContainerCluster) id() (string, error) {
	return "alicloud.sas.containerCluster/" + r.ClusterId.Data, nil
}

// ackCluster resolves the ACK cluster behind an ACK entry through the cached
// cluster listing. A cluster the listing does not hold, for example one outside
// the scanned regions, resolves to null; a listing that failed is an error, so
// a refused ACK listing is not reported as a cluster that does not exist.
func (r *mqlAlicloudSasContainerCluster) ackCluster() (*mqlAlicloudCsCluster, error) {
	if r.cacheAckClusterID == "" {
		r.AckCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cluster, err := resolveCsClusterByID(r.MqlRuntime, r.cacheAckClusterID)
	if err != nil {
		return nil, err
	}
	if cluster == nil {
		log.Debug().Str("cluster", r.cacheAckClusterID).
			Msg("alicloud> ACK cluster behind a Security Center container cluster is not in the cluster listing")
		r.AckCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cluster, nil
}

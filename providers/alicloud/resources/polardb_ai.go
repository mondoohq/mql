// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	polardb "github.com/alibabacloud-go/polardb-20170801/v10/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// polardbAIPageSize is the page size for DescribeAIDBClusters, which accepts
// 30, 50, or 100.
const polardbAIPageSize int32 = 100

// mqlAlicloudPolardbAiClusterInternal keeps the identifiers the typed
// references need, and the DescribeAIDBClusterAttribute response that every
// model serving field reads, fetched once on first use.
type mqlAlicloudPolardbAiClusterInternal struct {
	region             string
	cacheVpcID         string
	cacheVswitchID     string
	cacheKubeClusterID string

	attrLock    sync.Mutex
	attrFetched bool
	attr        *polardb.DescribeAIDBClusterAttributeResponseBody
	attrErr     error
}

// aiClusters lists the PolarDB AI clusters across every enabled region.
//
// A first-page error means the region does not offer PolarDB for AI or the
// credential cannot read it there; that region is skipped and the others are
// kept. A later-page error is returned, because a truncated walk would report
// fewer clusters than exist.
func (r *mqlAlicloudPolardb) aiClusters() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, region := range regions {
		client, err := conn.PolarDBClient(region)
		if err != nil {
			return nil, err
		}

		seen := 0
		for page := int32(1); ; page++ {
			resp, err := client.DescribeAIDBClusters(&polardb.DescribeAIDBClustersRequest{
				RegionId:   tea.String(region),
				PageNumber: tea.Int32(page),
				PageSize:   tea.Int32(polardbAIPageSize),
			})
			if err != nil {
				if page == 1 {
					logSkippedRegion(err, "PolarDB AI", region)
					break
				}
				return nil, classifyAlicloudError(err, "polardb:DescribeAIDBClusters")
			}
			if resp == nil || resp.Body == nil || resp.Body.Items == nil {
				break
			}

			items := resp.Body.Items.DBCluster
			for _, c := range items {
				seen++
				if c == nil || tea.StringValue(c.DBClusterId) == "" {
					continue
				}
				cluster, err := newPolardbAiCluster(r.MqlRuntime, region, c)
				if err != nil {
					return nil, err
				}
				res = append(res, cluster)
			}

			if polardbAIPagesDone(seen, len(items), resp.Body.TotalRecordCount) {
				break
			}
		}
	}
	return res, nil
}

// polardbAIPagesDone reports whether a DescribeAIDBClusters walk is complete:
// the total has been seen, or the page came back short.
func polardbAIPagesDone(seen, pageLen int, total *int32) bool {
	if total != nil && seen >= int(*total) {
		return true
	}
	return pageLen < int(polardbAIPageSize)
}

func newPolardbAiCluster(runtime *plugin.Runtime, region string, c *polardb.DescribeAIDBClustersResponseBodyItemsDBCluster) (*mqlAlicloudPolardbAiCluster, error) {
	resource, err := CreateResource(runtime, "alicloud.polardb.aiCluster", polardbAiClusterArgs(region, c))
	if err != nil {
		return nil, err
	}
	cluster := resource.(*mqlAlicloudPolardbAiCluster)
	cluster.region = region
	cluster.cacheVpcID = tea.StringValue(c.VpcId)
	cluster.cacheVswitchID = tea.StringValue(c.VswitchId)
	cluster.cacheKubeClusterID = tea.StringValue(c.KubeClusterId)
	return cluster, nil
}

// polardbAiClusterArgs maps a DescribeAIDBClusters entry onto the resource
// fields. The listing reports the cluster's own region, and the region
// iterated over is used only when it does not.
func polardbAiClusterArgs(region string, c *polardb.DescribeAIDBClustersResponseBodyItemsDBCluster) map[string]*llx.RawData {
	if v := tea.StringValue(c.RegionId); v != "" {
		region = v
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(region + "/" + tea.StringValue(c.DBClusterId)),
		"dbClusterId": llx.StringDataPtr(c.DBClusterId),
		"regionId":    llx.StringData(region),
		"zoneId":      llx.StringDataPtr(c.ZoneId),
		"description": llx.StringDataPtr(c.DBClusterDescription),
		"status":      llx.StringDataPtr(c.DBClusterStatus),
		"aiNodeType":  llx.StringDataPtr(c.AiNodeType),
		"modelType":   llx.StringDataPtr(c.ModelType),
		"runType":     llx.StringDataPtr(c.RunType),
		"nodeClass":   llx.StringDataPtr(c.DBNodeClass),
		"payType":     llx.StringDataPtr(c.PayType),
		"lockMode":    llx.StringDataPtr(c.LockMode),
		"expired":     llx.BoolDataPtr(c.Expired),
		"createTime":  llx.TimeDataPtr(parseAlicloudTime(c.CreateTime)),
		"expireTime":  llx.TimeDataPtr(parseAlicloudTime(c.ExpireTime)),
		"tags":        llx.MapData(polardbAITags(c.Tags), types.String),
	}
}

func polardbAITags(tags *polardb.DescribeAIDBClustersResponseBodyItemsDBClusterTags) map[string]any {
	res := map[string]any{}
	if tags == nil {
		return res
	}
	for _, t := range tags.Tag {
		if t == nil || t.Key == nil {
			continue
		}
		res[*t.Key] = tea.StringValue(t.Value)
	}
	return res
}

func (r *mqlAlicloudPolardbAiCluster) id() (string, error) {
	return r.RegionId.Data + "/" + r.DbClusterId.Data, nil
}

// attribute fetches DescribeAIDBClusterAttribute once. The response also
// carries the service API key, the startup commands, and the container
// environment values; none of them leave this struct.
func (r *mqlAlicloudPolardbAiCluster) attribute() (*polardb.DescribeAIDBClusterAttributeResponseBody, error) {
	r.attrLock.Lock()
	defer r.attrLock.Unlock()
	if r.attrFetched {
		return r.attr, r.attrErr
	}

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.PolarDBClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeAIDBClusterAttribute(&polardb.DescribeAIDBClusterAttributeRequest{
		DBClusterId: tea.String(r.DbClusterId.Data),
	})
	r.attrFetched = true
	if err != nil {
		r.attrErr = classifyAlicloudError(err, "polardb:DescribeAIDBClusterAttribute")
		return nil, r.attrErr
	}
	if resp == nil || resp.Body == nil {
		r.attrErr = fmt.Errorf("alicloud.polardb.aiCluster %q returned no attributes", r.DbClusterId.Data)
		return nil, r.attrErr
	}
	r.attr = resp.Body
	return r.attr, nil
}

// attrString reads one string attribute of the cluster.
func (r *mqlAlicloudPolardbAiCluster) attrString(get func(*polardb.DescribeAIDBClusterAttributeResponseBody) *string) (string, error) {
	attr, err := r.attribute()
	if err != nil {
		return "", err
	}
	return tea.StringValue(get(attr)), nil
}

func (r *mqlAlicloudPolardbAiCluster) modelName() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.ModelName })
}

func (r *mqlAlicloudPolardbAiCluster) displayModelName() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.DisplayModelName })
}

func (r *mqlAlicloudPolardbAiCluster) baseModelName() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.BaseModelName })
}

func (r *mqlAlicloudPolardbAiCluster) customModelName() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.CustomModelName })
}

func (r *mqlAlicloudPolardbAiCluster) deployForm() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.DeployForm })
}

func (r *mqlAlicloudPolardbAiCluster) imageName() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.ImageName })
}

func (r *mqlAlicloudPolardbAiCluster) inferenceEngine() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.InferenceEngine })
}

func (r *mqlAlicloudPolardbAiCluster) weightSource() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string { return a.Source })
}

func (r *mqlAlicloudPolardbAiCluster) ossPath() (string, error) {
	return r.attrString(func(a *polardb.DescribeAIDBClusterAttributeResponseBody) *string {
		if tea.StringValue(a.CustomOssPath) != "" {
			return a.CustomOssPath
		}
		return a.OssPath
	})
}

func (r *mqlAlicloudPolardbAiCluster) modelId() (string, error) {
	attr, err := r.attribute()
	if err != nil {
		return "", err
	}
	return polardbAIModelID(attr.ModelId), nil
}

// polardbAIModelID renders the ModelId attribute, which the API declares
// without a type and which decodes as a string or a JSON number. Absent or
// empty is "".
func polardbAIModelID(v any) string {
	switch id := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(id)
	case *string:
		return strings.TrimSpace(tea.StringValue(id))
	case float64:
		return fmt.Sprintf("%.0f", id)
	default:
		return fmt.Sprint(id)
	}
}

// polardbAIOssBucketName returns the OSS bucket holding the model weights:
// the bucket the API names, or else the first segment of the OSS path, which
// the API writes as /<bucket>/<key>. Empty when the weights are not in OSS.
func polardbAIOssBucketName(a *polardb.DescribeAIDBClusterAttributeResponseBody) string {
	if a == nil {
		return ""
	}
	if name := strings.TrimSpace(tea.StringValue(a.CustomOssBucketName)); name != "" {
		return name
	}
	for _, p := range []*string{a.CustomOssPath, a.OssPath} {
		path := strings.TrimSpace(tea.StringValue(p))
		path = strings.TrimPrefix(path, "oss://")
		path = strings.TrimLeft(path, "/")
		if bucket, _, _ := strings.Cut(path, "/"); bucket != "" {
			return bucket
		}
	}
	return ""
}

// ossBucket resolves the bucket holding the model weights. A bucket that
// cannot be read resolves to null: OSS is a separate service the credential
// may not reach, and the weights may sit in another account's bucket.
func (r *mqlAlicloudPolardbAiCluster) ossBucket() (*mqlAlicloudOssBucket, error) {
	attr, err := r.attribute()
	if err != nil {
		return nil, err
	}
	name := polardbAIOssBucketName(attr)
	if name == "" {
		r.OssBucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	bucket, err := resolveOssBucket(r.MqlRuntime, name)
	if err != nil || bucket == nil {
		log.Debug().Err(err).Str("bucket", name).Str("dbClusterId", r.DbClusterId.Data).
			Msg("alicloud> unable to resolve the OSS bucket of a PolarDB AI cluster")
		r.OssBucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return bucket, nil
}

// polardbAIWhitelistGroups maps the SecurityIPGroups attribute to dicts, and
// returns every whitelist entry of every group in one list.
func polardbAIWhitelistGroups(groups []*polardb.DescribeAIDBClusterAttributeResponseBodySecurityIPGroups) (dicts []any, entries []any) {
	dicts = []any{}
	entries = []any{}
	for _, g := range groups {
		if g == nil {
			continue
		}
		ips := appendSecurityIps([]any{}, g.SecurityIps)
		entries = append(entries, ips...)
		dicts = append(dicts, map[string]any{
			"name":        tea.StringValue(g.DBInstanceIPArrayName),
			"attribute":   tea.StringValue(g.DBInstanceIPArrayAttribute),
			"securityIps": ips,
		})
	}
	return dicts, entries
}

func (r *mqlAlicloudPolardbAiCluster) securityIpGroups() ([]any, error) {
	attr, err := r.attribute()
	if err != nil {
		return nil, err
	}
	dicts, _ := polardbAIWhitelistGroups(attr.SecurityIPGroups)
	return dicts, nil
}

func (r *mqlAlicloudPolardbAiCluster) accessWhitelist() ([]any, error) {
	attr, err := r.attribute()
	if err != nil {
		return nil, err
	}
	_, entries := polardbAIWhitelistGroups(attr.SecurityIPGroups)
	return entries, nil
}

func (r *mqlAlicloudPolardbAiCluster) whitelistAllowsAllAddresses() (bool, error) {
	return resolveWhitelistAllowsAllAddresses(r.GetAccessWhitelist())
}

// polardbAIEndpoints flattens the EndpointList attribute into one dict per
// network address.
func polardbAIEndpoints(list []*polardb.DescribeAIDBClusterAttributeResponseBodyEndpointList) []any {
	res := []any{}
	for _, e := range list {
		if e == nil {
			continue
		}
		for _, n := range e.NetInfoItems {
			if n == nil {
				continue
			}
			res = append(res, map[string]any{
				"connectionString": tea.StringValue(n.ConnectionString),
				"netType":          tea.StringValue(n.NetType),
				"port":             tea.StringValue(n.Port),
			})
		}
	}
	return res
}

func (r *mqlAlicloudPolardbAiCluster) endpoints() ([]any, error) {
	attr, err := r.attribute()
	if err != nil {
		return nil, err
	}
	return polardbAIEndpoints(attr.EndpointList), nil
}

// polardbAISupportedApis maps the SupportedApis attribute to dicts.
func polardbAISupportedApis(apis []*polardb.DescribeAIDBClusterAttributeResponseBodySupportedApis) []any {
	res := []any{}
	for _, a := range apis {
		if a == nil {
			continue
		}
		res = append(res, map[string]any{
			"apiName":        tea.StringValue(a.ApiName),
			"path":           tea.StringValue(a.Path),
			"protocol":       tea.StringValue(a.Protocol),
			"generationMode": tea.StringValue(a.GenerationMode),
		})
	}
	return res
}

func (r *mqlAlicloudPolardbAiCluster) supportedApis() ([]any, error) {
	attr, err := r.attribute()
	if err != nil {
		return nil, err
	}
	return polardbAISupportedApis(attr.SupportedApis), nil
}

func (r *mqlAlicloudPolardbAiCluster) engineMetricCollectEnabled() (bool, error) {
	attr, err := r.attribute()
	if err != nil {
		return false, err
	}
	if attr.EngineMetricCollectEnabled == nil {
		r.EngineMetricCollectEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *attr.EngineMetricCollectEnabled, nil
}

func (r *mqlAlicloudPolardbAiCluster) gpuMetricCollectEnabled() (bool, error) {
	attr, err := r.attribute()
	if err != nil {
		return false, err
	}
	if attr.GpuMetricCollectEnabled == nil {
		r.GpuMetricCollectEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *attr.GpuMetricCollectEnabled, nil
}

// polardbAIContainerEnvKeys returns the sorted, distinct names of the container
// environment variables set on the cluster and on each of its nodes. Only the
// names are read: the values commonly carry credentials.
func polardbAIContainerEnvKeys(a *polardb.DescribeAIDBClusterAttributeResponseBody) []any {
	if a == nil {
		return []any{}
	}
	envs := []map[string]*string{a.ContainerEnv}
	for _, n := range a.DBNodes {
		if n != nil {
			envs = append(envs, n.ContainerEnv)
		}
	}
	for _, it := range a.Items {
		if it != nil {
			envs = append(envs, it.ContainerEnv)
		}
	}

	keys := []string{}
	for _, env := range envs {
		for k := range env {
			if k = strings.TrimSpace(k); k != "" {
				keys = append(keys, k)
			}
		}
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)

	res := make([]any, len(keys))
	for i, k := range keys {
		res[i] = k
	}
	return res
}

func (r *mqlAlicloudPolardbAiCluster) containerEnvKeys() ([]any, error) {
	attr, err := r.attribute()
	if err != nil {
		return nil, err
	}
	return polardbAIContainerEnvKeys(attr), nil
}

func (r *mqlAlicloudPolardbAiCluster) vpc() (*mqlAlicloudVpcNetwork, error) {
	if r.cacheVpcID == "" {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := resolveVpcNetwork(r.MqlRuntime, r.region, r.cacheVpcID)
	if err != nil || res == nil {
		log.Debug().Err(err).Str("vpcId", r.cacheVpcID).Msg("alicloud> unable to resolve the VPC of a PolarDB AI cluster")
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlAlicloudPolardbAiCluster) vswitch() (*mqlAlicloudVpcVswitch, error) {
	if r.cacheVswitchID == "" {
		r.Vswitch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := resolveVpcVswitch(r.MqlRuntime, r.region, r.cacheVswitchID)
	if err != nil || res == nil {
		log.Debug().Err(err).Str("vSwitchId", r.cacheVswitchID).Msg("alicloud> unable to resolve the vSwitch of a PolarDB AI cluster")
		r.Vswitch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

// ackCluster resolves the ACK cluster that runs the model service through the
// cached cluster listing. A listing that failed is an error; a cluster the
// listing does not hold is null.
func (r *mqlAlicloudPolardbAiCluster) ackCluster() (*mqlAlicloudCsCluster, error) {
	if r.cacheKubeClusterID == "" {
		r.AckCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cluster, err := resolveCsClusterByID(r.MqlRuntime, r.cacheKubeClusterID)
	if err != nil {
		return nil, err
	}
	if cluster == nil {
		r.AckCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cluster, nil
}

func (r *mqlAlicloudPolardbAiCluster) securityGroup() (*mqlAlicloudEcsSecuritygroup, error) {
	attr, err := r.attribute()
	if err != nil {
		return nil, err
	}
	sgID := tea.StringValue(attr.EcsSecurityGroupId)
	if sgID == "" {
		r.SecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	sg, err := resolveEcsSecuritygroup(r.MqlRuntime, r.region, sgID)
	if err != nil || sg == nil {
		log.Debug().Err(err).Str("securityGroupId", sgID).Msg("alicloud> unable to resolve the security group of a PolarDB AI cluster")
		r.SecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return sg, nil
}

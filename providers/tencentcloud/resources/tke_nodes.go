// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"slices"

	autoscaling "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/as/v20180419"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tke "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/tke/v20180525"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

// tkeLaunchConfigurationsPerCall is the documented maximum number of
// LaunchConfigurationIds one DescribeLaunchConfigurations call takes.
const tkeLaunchConfigurationsPerCall = 100

// tkeWorkerRole is the role DescribeClusterInstances lists by default. It is
// sent explicitly, so that the listing does not depend on the default.
const tkeWorkerRole = "WORKER"

// fetchTkeNodePools reads the node pools of one cluster. The API takes no
// offset or limit and answers with every node pool.
func fetchTkeNodePools(c *tke.Client, clusterID string) ([]*tke.NodePool, error) {
	req := tke.NewDescribeClusterNodePoolsRequest()
	req.ClusterId = common.StringPtr(clusterID)
	resp, err := c.DescribeClusterNodePools(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	return nonNil(resp.Response.NodePoolSet), nil
}

// fetchTkeWorkerNodes reads the worker nodes of one cluster.
func fetchTkeWorkerNodes(c *tke.Client, clusterID string) ([]*tke.Instance, error) {
	return pageAll(regionalPageSize, func(i *tke.Instance) string { return strVal(i.InstanceId) },
		func(page, size uint64) ([]*tke.Instance, uint64, error) {
			req := tke.NewDescribeClusterInstancesRequest()
			req.ClusterId = common.StringPtr(clusterID)
			req.InstanceRole = common.StringPtr(tkeWorkerRole)
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			resp, err := c.DescribeClusterInstances(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.InstanceSet), u64(resp.Response.TotalCount), nil
		})
}

// tkeLaunchConfig is what a launch configuration gives every node an Auto
// Scaling group creates. It holds no user data, only whether some is set.
type tkeLaunchConfig struct {
	securityGroupIDs       []string
	keyIDs                 []string
	instanceTypes          []string
	camRoleName            string
	publicIPAssigned       *bool
	internetMaxBandwidth   *int64
	systemDiskEncrypted    *bool
	securityServiceEnabled *bool
	monitorServiceEnabled  *bool
	hasUserData            bool
}

// uniqueStrings returns the distinct non-empty values, in order.
func uniqueStrings(ptrs []*string) []string {
	res := []string{}
	for _, p := range ptrs {
		if p != nil && *p != "" && !slices.Contains(res, *p) {
			res = append(res, *p)
		}
	}
	return res
}

// newTkeLaunchConfig keeps the settings of a launch configuration that are
// exposed. The content of the user data is dropped here.
func newTkeLaunchConfig(lc *autoscaling.LaunchConfiguration) *tkeLaunchConfig {
	res := &tkeLaunchConfig{
		securityGroupIDs: uniqueStrings(lc.SecurityGroupIds),
		keyIDs:           []string{},
		instanceTypes:    uniqueStrings(lc.InstanceTypes),
		camRoleName:      strVal(lc.CamRoleName),
		hasUserData:      strVal(lc.UserData) != "",
	}
	if len(res.instanceTypes) == 0 {
		res.instanceTypes = uniqueStrings([]*string{lc.InstanceType})
	}
	if lc.LoginSettings != nil {
		res.keyIDs = uniqueStrings(lc.LoginSettings.KeyIds)
	}
	if ia := lc.InternetAccessible; ia != nil {
		res.publicIPAssigned = ia.PublicIpAssigned
		if ia.InternetMaxBandwidthOut != nil {
			res.internetMaxBandwidth = common.Int64Ptr(u64Val(ia.InternetMaxBandwidthOut))
		}
	}
	if lc.SystemDisk != nil {
		res.systemDiskEncrypted = lc.SystemDisk.Encrypt
	}
	if es := lc.EnhancedService; es != nil {
		if es.SecurityService != nil {
			res.securityServiceEnabled = es.SecurityService.Enabled
		}
		if es.MonitorService != nil {
			res.monitorServiceEnabled = es.MonitorService.Enabled
		}
	}
	return res
}

// fetchTkeLaunchConfigs reads launch configurations by ID, a hundred per
// call. An ID the service does not answer for is absent from the map.
func fetchTkeLaunchConfigs(c *autoscaling.Client, ids []string) (map[string]*tkeLaunchConfig, error) {
	res := make(map[string]*tkeLaunchConfig, len(ids))
	for _, batch := range chunks(ids, tkeLaunchConfigurationsPerCall) {
		req := autoscaling.NewDescribeLaunchConfigurationsRequest()
		req.LaunchConfigurationIds = common.StringPtrs(batch)
		// The default Limit of 20 would cut the answer short.
		req.Limit = common.Uint64Ptr(uint64(len(batch)))
		resp, err := c.DescribeLaunchConfigurations(req)
		if err != nil {
			return nil, err
		}
		if resp.Response == nil {
			continue
		}
		for _, lc := range resp.Response.LaunchConfigurationSet {
			if lc != nil && strVal(lc.LaunchConfigurationId) != "" {
				res[*lc.LaunchConfigurationId] = newTkeLaunchConfig(lc)
			}
		}
	}
	return res, nil
}

// tkeAutoscalingEnabled maps the autoscaling state of a node pool to a
// boolean. It is nil for no state and for a state that is neither, such as
// a transition.
func tkeAutoscalingEnabled(status *string) *bool {
	switch strVal(status) {
	case "enabled":
		return common.BoolPtr(true)
	case "disabled":
		return common.BoolPtr(false)
	}
	return nil
}

// tkeFlag reads a 0 or 1 integer as a boolean, nil when the API gave none.
func tkeFlag(v *int64) *bool {
	if v == nil {
		return nil
	}
	return common.BoolPtr(*v != 0)
}

func tkeTaints(taints []*tke.Taint) []any {
	res := make([]any, 0, len(taints))
	for _, t := range taints {
		if t == nil {
			continue
		}
		res = append(res, map[string]any{
			"key":    strVal(t.Key),
			"value":  strVal(t.Value),
			"effect": strVal(t.Effect),
		})
	}
	return res
}

func tkeNodePoolArgs(region, clusterID string, np *tke.NodePool) map[string]*llx.RawData {
	var runtimeCfg tke.RuntimeConfig
	if np.RuntimeConfig != nil {
		runtimeCfg = *np.RuntimeConfig
	}
	var manual, scaled *int64
	if s := np.NodeCountSummary; s != nil {
		if s.ManuallyAdded != nil {
			manual = s.ManuallyAdded.Total
		}
		if s.AutoscalingAdded != nil {
			scaled = s.AutoscalingAdded.Total
		}
	}
	var kubelet []*string
	if np.ExtraArgs != nil {
		kubelet = np.ExtraArgs.Kubelet
	}
	return map[string]*llx.RawData{
		"__id":                      llx.StringData("tencentcloud.tke.nodePool/" + region + "/" + clusterID + "/" + strVal(np.NodePoolId)),
		"nodePoolId":                llx.StringDataPtr(np.NodePoolId),
		"name":                      llx.StringDataPtr(np.Name),
		"clusterId":                 llx.StringData(clusterID),
		"region":                    llx.StringData(region),
		"state":                     llx.StringDataPtr(np.LifeState),
		"osName":                    llx.StringDataPtr(np.NodePoolOs),
		"osCustomizeType":           llx.StringDataPtr(np.OsCustomizeType),
		"containerRuntime":          llx.StringDataPtr(nonEmpty(runtimeCfg.RuntimeType)),
		"runtimeVersion":            llx.StringDataPtr(nonEmpty(runtimeCfg.RuntimeVersion)),
		"autoscalingGroupId":        llx.StringDataPtr(np.AutoscalingGroupId),
		"launchConfigurationId":     llx.StringDataPtr(np.LaunchConfigurationId),
		"autoscalingStatus":         llx.StringDataPtr(np.AutoscalingGroupStatus),
		"autoscalingEnabled":        llx.BoolDataPtr(tkeAutoscalingEnabled(np.AutoscalingGroupStatus)),
		"minNodeCount":              llx.IntDataPtr(np.MinNodesNum),
		"maxNodeCount":              llx.IntDataPtr(np.MaxNodesNum),
		"desiredNodeCount":          llx.IntDataPtr(np.DesiredNodesNum),
		"manuallyAddedNodeCount":    llx.IntDataPtr(manual),
		"autoscalingAddedNodeCount": llx.IntDataPtr(scaled),
		"labels": llx.MapData(tagMap(np.Labels, func(l *tke.Label) (*string, *string) { return l.Name, l.Value }),
			types.String),
		"taints":                    llx.ArrayData(tkeTaints(np.Taints), types.Dict),
		"kubeletExtraArgs":          llx.ArrayData(strSlice(kubelet), types.String),
		"unschedulable":             llx.BoolDataPtr(tkeFlag(np.Unschedulable)),
		"deletionProtectionEnabled": llx.BoolDataPtr(np.DeletionProtection),
		// Only whether a script is set is kept, never the script.
		"hasUserScript": llx.BoolData(strVal(np.UserScript) != "" || strVal(np.PreStartUserScript) != ""),
		"tags": llx.MapData(tagMap(np.Tags, func(t *tke.Tag) (*string, *string) { return t.Key, t.Value }),
			types.String),
	}
}

func tkeNodeArgs(region, clusterID string, inst *tke.Instance) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringData("tencentcloud.tke.node/" + region + "/" + clusterID + "/" + strVal(inst.InstanceId)),
		"instanceId":         llx.StringDataPtr(inst.InstanceId),
		"clusterId":          llx.StringData(clusterID),
		"region":             llx.StringData(region),
		"role":               llx.StringDataPtr(inst.InstanceRole),
		"state":              llx.StringDataPtr(inst.InstanceState),
		"failureReason":      llx.StringDataPtr(nonEmpty(inst.FailedReason)),
		"drainStatus":        llx.StringDataPtr(nonEmpty(inst.DrainStatus)),
		"privateIpAddress":   llx.StringDataPtr(inst.LanIP),
		"createdAt":          llx.TimeDataPtr(parseTencentTime(inst.CreatedTime)),
		"autoscalingGroupId": llx.StringDataPtr(nonEmpty(inst.AutoscalingGroupId)),
	}
}

type mqlTencentcloudTkeNodePoolInternal struct {
	cacheImageID string
}

type mqlTencentcloudTkeNodeInternal struct {
	cacheNodePoolID string
}

func (r *mqlTencentcloudTkeCluster) nodePools() ([]any, error) {
	client, err := r.tkeClient()
	if err != nil {
		return nil, err
	}
	pools, err := fetchTkeNodePools(client, r.ClusterId.Data)
	if err != nil {
		return nil, classifyError(err, "tke:DescribeClusterNodePools")
	}
	res := make([]any, 0, len(pools))
	for _, np := range pools {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.tke.nodePool", tkeNodePoolArgs(r.Region.Data, r.ClusterId.Data, np))
		if err != nil {
			return nil, err
		}
		pool := created.(*mqlTencentcloudTkeNodePool)
		pool.cacheImageID = strVal(np.ImageId)
		res = append(res, pool)
	}
	return res, nil
}

func (r *mqlTencentcloudTkeCluster) nodes() ([]any, error) {
	client, err := r.tkeClient()
	if err != nil {
		return nil, err
	}
	nodes, err := fetchTkeWorkerNodes(client, r.ClusterId.Data)
	if err != nil {
		return nil, classifyError(err, "tke:DescribeClusterInstances")
	}
	res := make([]any, 0, len(nodes))
	for _, inst := range nodes {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.tke.node", tkeNodeArgs(r.Region.Data, r.ClusterId.Data, inst))
		if err != nil {
			return nil, err
		}
		node := created.(*mqlTencentcloudTkeNode)
		node.cacheNodePoolID = strVal(inst.NodePoolId)
		res = append(res, node)
	}
	return res, nil
}

// fetchLaunchConfigs reads the launch configurations of all node pools of
// the cluster at once, on first use.
func (r *mqlTencentcloudTkeCluster) fetchLaunchConfigs() (map[string]*tkeLaunchConfig, error) {
	configs, err := r.launchConfigs.get(func() (*map[string]*tkeLaunchConfig, error) {
		pools := r.GetNodePools()
		if pools.Error != nil {
			return nil, pools.Error
		}
		ids := []string{}
		for _, it := range pools.Data {
			id := it.(*mqlTencentcloudTkeNodePool).LaunchConfigurationId.Data
			if id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).AutoScaling(r.Region.Data)
		if err != nil {
			return nil, err
		}
		res, err := fetchTkeLaunchConfigs(client, ids)
		if err != nil {
			return nil, classifyError(err, "as:DescribeLaunchConfigurations")
		}
		return &res, nil
	})
	if err != nil {
		return nil, err
	}
	return *configs, nil
}

// tkeClusterByID resolves a cluster through the cached cluster list.
func tkeClusterByID(runtime *plugin.Runtime, region, clusterID string) (*mqlTencentcloudTkeCluster, error) {
	clusters, err := rootList(runtime, "tencentcloud.tke", (*mqlTencentcloudTke).GetClusters)()
	if err != nil {
		return nil, err
	}
	for _, it := range clusters {
		if c := it.(*mqlTencentcloudTkeCluster); c.ClusterId.Data == clusterID && c.Region.Data == region {
			return c, nil
		}
	}
	return nil, fmt.Errorf("tencentcloud.tke.cluster with clusterId %q not found in region %s", clusterID, region)
}

// launchConfig returns the launch configuration of the node pool. It is nil
// when the node pool names none, or Auto Scaling no longer holds it.
func (r *mqlTencentcloudTkeNodePool) launchConfig() (*tkeLaunchConfig, error) {
	id := r.LaunchConfigurationId.Data
	if id == "" {
		return nil, nil
	}
	cluster, err := tkeClusterByID(r.MqlRuntime, r.Region.Data, r.ClusterId.Data)
	if err != nil {
		return nil, err
	}
	configs, err := cluster.fetchLaunchConfigs()
	if err != nil {
		return nil, err
	}
	return configs[id], nil
}

// launchSetting reads one optional setting of the launch configuration, and
// sets the field null when there is no launch configuration or no setting.
func launchSetting[T any](r *mqlTencentcloudTkeNodePool, field *plugin.TValue[T], get func(*tkeLaunchConfig) *T) (T, error) {
	lc, err := r.launchConfig()
	if err != nil {
		var zero T
		return zero, err
	}
	if lc == nil {
		return optionalField(nil, field)
	}
	return optionalField(get(lc), field)
}

func (r *mqlTencentcloudTkeNodePool) image() (*mqlTencentcloudCvmImage, error) {
	if r.cacheImageID == "" {
		r.Image.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	img, err := imageByID(r.MqlRuntime, r.Region.Data, r.cacheImageID)
	if err != nil {
		return nil, err
	}
	if img == nil {
		r.Image.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return img, nil
}

func (r *mqlTencentcloudTkeNodePool) securityGroups() ([]any, error) {
	lc, err := r.launchConfig()
	if err != nil {
		return nil, err
	}
	if lc == nil {
		r.SecurityGroups.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return securityGroupsByID(r.MqlRuntime, lc.securityGroupIDs)
}

func (r *mqlTencentcloudTkeNodePool) keyPairs() ([]any, error) {
	lc, err := r.launchConfig()
	if err != nil {
		return nil, err
	}
	if lc == nil {
		r.KeyPairs.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return keyPairsByID(r.MqlRuntime, lc.keyIDs)
}

func (r *mqlTencentcloudTkeNodePool) instanceTypes() ([]any, error) {
	lc, err := r.launchConfig()
	if err != nil {
		return nil, err
	}
	if lc == nil {
		r.InstanceTypes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make([]any, 0, len(lc.instanceTypes))
	for _, t := range lc.instanceTypes {
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlTencentcloudTkeNodePool) camRole() (*mqlTencentcloudCamRole, error) {
	lc, err := r.launchConfig()
	if err != nil {
		return nil, err
	}
	var role *mqlTencentcloudCamRole
	if lc != nil {
		if role, err = camRoleByName(r.MqlRuntime, lc.camRoleName); err != nil {
			return nil, err
		}
	}
	if role == nil {
		r.CamRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

func (r *mqlTencentcloudTkeNodePool) publicIpAssigned() (bool, error) {
	return launchSetting(r, &r.PublicIpAssigned, func(lc *tkeLaunchConfig) *bool { return lc.publicIPAssigned })
}

func (r *mqlTencentcloudTkeNodePool) internetMaxBandwidthOut() (int64, error) {
	return launchSetting(r, &r.InternetMaxBandwidthOut, func(lc *tkeLaunchConfig) *int64 { return lc.internetMaxBandwidth })
}

func (r *mqlTencentcloudTkeNodePool) systemDiskEncrypted() (bool, error) {
	return launchSetting(r, &r.SystemDiskEncrypted, func(lc *tkeLaunchConfig) *bool { return lc.systemDiskEncrypted })
}

func (r *mqlTencentcloudTkeNodePool) securityServiceEnabled() (bool, error) {
	return launchSetting(r, &r.SecurityServiceEnabled, func(lc *tkeLaunchConfig) *bool { return lc.securityServiceEnabled })
}

func (r *mqlTencentcloudTkeNodePool) monitorServiceEnabled() (bool, error) {
	return launchSetting(r, &r.MonitorServiceEnabled, func(lc *tkeLaunchConfig) *bool { return lc.monitorServiceEnabled })
}

func (r *mqlTencentcloudTkeNodePool) hasUserData() (bool, error) {
	return launchSetting(r, &r.HasUserData, func(lc *tkeLaunchConfig) *bool { return &lc.hasUserData })
}

func (r *mqlTencentcloudTkeNodePool) nodes() ([]any, error) {
	cluster, err := tkeClusterByID(r.MqlRuntime, r.Region.Data, r.ClusterId.Data)
	if err != nil {
		return nil, err
	}
	return cluster.nodesByPool.lookup(cluster.GetNodes(), func(n *mqlTencentcloudTkeNode) []string {
		return []string{n.cacheNodePoolID}
	}, r.NodePoolId.Data)
}

func (r *mqlTencentcloudTkeNode) instance() (*mqlTencentcloudCvmInstance, error) {
	inst, err := instanceByID(r.MqlRuntime, r.InstanceId.Data)
	if err != nil {
		return nil, err
	}
	if inst == nil {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return inst, nil
}

func (r *mqlTencentcloudTkeNode) nodePool() (*mqlTencentcloudTkeNodePool, error) {
	if r.cacheNodePoolID == "" {
		r.NodePool.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cluster, err := tkeClusterByID(r.MqlRuntime, r.Region.Data, r.ClusterId.Data)
	if err != nil {
		return nil, err
	}
	idx, err := cluster.nodePoolIdx.get(cluster.GetNodePools(), func(p *mqlTencentcloudTkeNodePool) string { return p.NodePoolId.Data })
	if err != nil {
		return nil, err
	}
	pool, ok := idx[r.cacheNodePoolID]
	if !ok {
		r.NodePool.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pool, nil
}

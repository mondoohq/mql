// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	autoscaling "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/as/v20180419"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tke "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/tke/v20180525"
)

func autoscalingClient(t *testing.T, api *fakeAPI) *autoscaling.Client {
	t.Helper()
	c, err := autoscaling.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	return c
}

func TestFetchTkeNodePools(t *testing.T) {
	// Synthetic: NodePool shape from the SDK model tke/v20180525.NodePool
	// (tencentcloud-sdk-go v1.3.238); no target showed this. A pool with
	// autoscaling on, a taint, a kubelet argument and a startup script.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeClusterNodePools", action)
		require.Equal(t, "cls-example1", params["ClusterId"])
		return `{"TotalCount":1,"NodePoolSet":[null,{"NodePoolId":"np-example1","Name":"workers","ClusterInstanceId":"cls-example1",
			"LifeState":"normal","LaunchConfigurationId":"asc-example1","AutoscalingGroupId":"asg-example1",
			"Labels":[{"Name":"tier","Value":"web"}],"Taints":[null,{"Key":"dedicated","Value":"web","Effect":"NoSchedule"}],
			"NodeCountSummary":{"ManuallyAdded":{"Total":1},"AutoscalingAdded":{"Total":4}},
			"AutoscalingGroupStatus":"enabled","MaxNodesNum":10,"MinNodesNum":2,"DesiredNodesNum":4,
			"RuntimeConfig":{"RuntimeType":"containerd","RuntimeVersion":"1.6.9"},"NodePoolOs":"tlinux3.1x86_64",
			"OsCustomizeType":"GENERAL","ImageId":"img-example1","UserScript":"example-script-content",
			"Tags":[{"Key":"env","Value":"prod"}],"DeletionProtection":true,
			"ExtraArgs":{"Kubelet":["anonymous-auth=false"]},"Unschedulable":0}],"RequestId":"r"}`
	})
	pools, err := fetchTkeNodePools(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	require.Len(t, pools, 1, "a null entry is dropped")

	args := tkeNodePoolArgs("ap-guangzhou", "cls-example1", pools[0])
	assert.Equal(t, "tencentcloud.tke.nodePool/ap-guangzhou/cls-example1/np-example1", args["__id"].Value)
	assert.Equal(t, "np-example1", args["nodePoolId"].Value)
	assert.Equal(t, "workers", args["name"].Value)
	assert.Equal(t, "normal", args["state"].Value)
	assert.Equal(t, "tlinux3.1x86_64", args["osName"].Value)
	assert.Equal(t, "GENERAL", args["osCustomizeType"].Value)
	assert.Equal(t, "containerd", args["containerRuntime"].Value)
	assert.Equal(t, "1.6.9", args["runtimeVersion"].Value)
	assert.Equal(t, "asg-example1", args["autoscalingGroupId"].Value)
	assert.Equal(t, "asc-example1", args["launchConfigurationId"].Value)
	assert.Equal(t, "enabled", args["autoscalingStatus"].Value)
	assert.Equal(t, true, args["autoscalingEnabled"].Value)
	assert.Equal(t, int64(2), args["minNodeCount"].Value)
	assert.Equal(t, int64(10), args["maxNodeCount"].Value)
	assert.Equal(t, int64(4), args["desiredNodeCount"].Value)
	assert.Equal(t, int64(1), args["manuallyAddedNodeCount"].Value)
	assert.Equal(t, int64(4), args["autoscalingAddedNodeCount"].Value)
	assert.Equal(t, map[string]any{"tier": "web"}, args["labels"].Value)
	assert.Equal(t, []any{map[string]any{"key": "dedicated", "value": "web", "effect": "NoSchedule"}}, args["taints"].Value)
	assert.Equal(t, []any{"anonymous-auth=false"}, args["kubeletExtraArgs"].Value)
	assert.Equal(t, false, args["unschedulable"].Value)
	assert.Equal(t, true, args["deletionProtectionEnabled"].Value)
	assert.Equal(t, true, args["hasUserScript"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
	for name, arg := range args {
		assert.NotContains(t, fmt.Sprint(arg.Value), "example-script-content", "%s must not carry the script", name)
	}
}

func TestTkeNodePoolArgsAbsentValues(t *testing.T) {
	// Synthetic: a node pool that reports only its ID; no target showed
	// this. What the API did not say is null, not a zero or a false.
	args := tkeNodePoolArgs("ap-guangzhou", "cls-example1", &tke.NodePool{NodePoolId: strPtr("np-bare")})
	for _, name := range []string{
		"containerRuntime", "runtimeVersion", "autoscalingEnabled", "minNodeCount", "maxNodeCount",
		"desiredNodeCount", "manuallyAddedNodeCount", "autoscalingAddedNodeCount", "unschedulable",
		"deletionProtectionEnabled",
	} {
		assert.Nil(t, args[name].Value, "%s is null when the API does not report it", name)
	}
	assert.Equal(t, false, args["hasUserScript"].Value)
	assert.Equal(t, []any{}, args["taints"].Value)
	assert.Equal(t, []any{}, args["kubeletExtraArgs"].Value)
	assert.Equal(t, map[string]any{}, args["labels"].Value)

	// Synthetic: a pool whose only script runs before the node is set up,
	// and which joins new nodes cordoned.
	args = tkeNodePoolArgs("ap-guangzhou", "cls-example1", &tke.NodePool{
		NodePoolId: strPtr("np-pre"), PreStartUserScript: strPtr("ZWNobyBoaQ=="), Unschedulable: common.Int64Ptr(1),
		RuntimeConfig: &tke.RuntimeConfig{RuntimeType: strPtr("")},
	})
	assert.Equal(t, true, args["hasUserScript"].Value)
	assert.Equal(t, true, args["unschedulable"].Value)
	assert.Nil(t, args["containerRuntime"].Value, "an empty runtime is null, not an empty string")

	// Synthetic: the same pool ID in two clusters and two regions.
	a := tkeNodePoolArgs("ap-guangzhou", "cls-a", &tke.NodePool{NodePoolId: strPtr("np-same")})
	b := tkeNodePoolArgs("ap-guangzhou", "cls-b", &tke.NodePool{NodePoolId: strPtr("np-same")})
	c := tkeNodePoolArgs("ap-shanghai", "cls-a", &tke.NodePool{NodePoolId: strPtr("np-same")})
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	assert.NotEqual(t, a["__id"].Value, c["__id"].Value)
}

func TestTkeAutoscalingEnabled(t *testing.T) {
	// Synthetic: the two settled states, a transition, and none; no target
	// showed these.
	on := tkeAutoscalingEnabled(strPtr("enabled"))
	require.NotNil(t, on)
	assert.True(t, *on)
	off := tkeAutoscalingEnabled(strPtr("disabled"))
	require.NotNil(t, off)
	assert.False(t, *off)
	assert.Nil(t, tkeAutoscalingEnabled(strPtr("disabling")), "a transition is neither")
	assert.Nil(t, tkeAutoscalingEnabled(nil), "no state is null, not false")
}

func TestFetchTkeWorkerNodes(t *testing.T) {
	// Synthetic: Instance shape from the SDK model tke/v20180525.Instance
	// (tencentcloud-sdk-go v1.3.238); no target showed this. 101 nodes, so
	// the listing takes two pages.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeClusterInstances", action)
		require.Equal(t, "cls-example1", params["ClusterId"])
		require.Equal(t, "WORKER", params["InstanceRole"])
		if offsetParam(params) == 0 {
			items := make([]string, 0, 100)
			for i := range 100 {
				items = append(items, fmt.Sprintf(`{"InstanceId":"ins-%03d","InstanceRole":"WORKER","InstanceState":"running"}`, i))
			}
			return `{"TotalCount":101,"InstanceSet":[` + strings.Join(items, ",") + `],"RequestId":"r"}`
		}
		return `{"TotalCount":101,"InstanceSet":[{"InstanceId":"ins-failed","InstanceRole":"WORKER","InstanceState":"failed",
			"FailedReason":"join cluster timeout","DrainStatus":"drained","CreatedTime":"2024-03-01T08:00:00Z","LanIP":"10.0.1.7",
			"NodePoolId":"np-example1","AutoscalingGroupId":"asg-example1"}],"RequestId":"r"}`
	})
	nodes, err := fetchTkeWorkerNodes(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	require.Len(t, nodes, 101)
	require.Len(t, api.calls, 2)
	assert.Equal(t, 100, offsetParam(api.calls[1].params), "the second page starts after the first full page")

	args := tkeNodeArgs("ap-guangzhou", "cls-example1", nodes[100])
	assert.Equal(t, "tencentcloud.tke.node/ap-guangzhou/cls-example1/ins-failed", args["__id"].Value)
	assert.Equal(t, "ins-failed", args["instanceId"].Value)
	assert.Equal(t, "WORKER", args["role"].Value)
	assert.Equal(t, "failed", args["state"].Value)
	assert.Equal(t, "join cluster timeout", args["failureReason"].Value)
	assert.Equal(t, "drained", args["drainStatus"].Value)
	assert.Equal(t, "10.0.1.7", args["privateIpAddress"].Value)
	assert.Equal(t, "asg-example1", args["autoscalingGroupId"].Value)
	created, ok := args["createdAt"].Value.(*time.Time)
	require.True(t, ok)
	assert.Equal(t, time.Date(2024, 3, 1, 8, 0, 0, 0, time.UTC), *created)

	// Synthetic: a healthy node reports empty strings for what does not
	// apply to it.
	healthy := tkeNodeArgs("ap-guangzhou", "cls-example1", &tke.Instance{
		InstanceId: strPtr("ins-ok"), FailedReason: strPtr(""), DrainStatus: strPtr(""), AutoscalingGroupId: strPtr(""),
	})
	assert.Nil(t, healthy["failureReason"].Value, "no failure is null, not an empty reason")
	assert.Nil(t, healthy["drainStatus"].Value)
	assert.Nil(t, healthy["autoscalingGroupId"].Value)
	assert.Nil(t, healthy["createdAt"].Value, "no timestamp is null, not year 1")
}

func TestFetchTkeLaunchConfigs(t *testing.T) {
	// Synthetic: LaunchConfiguration shape from the SDK model
	// as/v20180419.LaunchConfiguration (tencentcloud-sdk-go v1.3.173); no
	// target showed this. Nodes with a public address, two key pairs (one
	// listed twice), a role, and user data.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeLaunchConfigurations", action)
		require.Equal(t, []any{"asc-example1", "asc-gone"}, params["LaunchConfigurationIds"])
		require.EqualValues(t, 2, params["Limit"], "the default limit of 20 is not relied on")
		return `{"TotalCount":1,"LaunchConfigurationSet":[{"LaunchConfigurationId":"asc-example1","InstanceType":"S5.MEDIUM4",
			"InstanceTypes":["S5.MEDIUM4","S5.LARGE8"],"SystemDisk":{"DiskType":"CLOUD_PREMIUM","DiskSize":50,"Encrypt":true},
			"LoginSettings":{"KeyIds":["skey-example1","skey-example2","skey-example1"]},
			"InternetAccessible":{"InternetChargeType":"TRAFFIC_POSTPAID_BY_HOUR","InternetMaxBandwidthOut":5,"PublicIpAssigned":true},
			"SecurityGroupIds":["sg-example1","sg-example2"],"UserData":"example-script-content",
			"EnhancedService":{"SecurityService":{"Enabled":false},"MonitorService":{"Enabled":true}},
			"CamRoleName":"TKE_QCSLinkedRoleInNode"}],"RequestId":"r"}`
	})
	configs, err := fetchTkeLaunchConfigs(autoscalingClient(t, api), []string{"asc-example1", "asc-gone"})
	require.NoError(t, err)
	assert.NotContains(t, configs, "asc-gone", "a launch configuration the service does not answer for is absent")
	lc := configs["asc-example1"]
	require.NotNil(t, lc)
	assert.Equal(t, []string{"sg-example1", "sg-example2"}, lc.securityGroupIDs)
	assert.Equal(t, []string{"skey-example1", "skey-example2"}, lc.keyIDs)
	assert.Equal(t, []string{"S5.MEDIUM4", "S5.LARGE8"}, lc.instanceTypes)
	assert.Equal(t, "TKE_QCSLinkedRoleInNode", lc.camRoleName)
	require.NotNil(t, lc.publicIPAssigned)
	assert.True(t, *lc.publicIPAssigned)
	require.NotNil(t, lc.internetMaxBandwidth)
	assert.Equal(t, int64(5), *lc.internetMaxBandwidth)
	require.NotNil(t, lc.systemDiskEncrypted)
	assert.True(t, *lc.systemDiskEncrypted)
	require.NotNil(t, lc.securityServiceEnabled)
	assert.False(t, *lc.securityServiceEnabled)
	require.NotNil(t, lc.monitorServiceEnabled)
	assert.True(t, *lc.monitorServiceEnabled)
	assert.True(t, lc.hasUserData)
	assert.NotContains(t, fmt.Sprintf("%+v", *lc), "example-script-content", "the user data itself is not kept")
}

func TestFetchTkeLaunchConfigsBatches(t *testing.T) {
	// Synthetic: DescribeLaunchConfigurations takes at most 100
	// LaunchConfigurationIds per call.
	api := newFakeAPI(t, func(string, map[string]any) string {
		return `{"TotalCount":0,"LaunchConfigurationSet":[],"RequestId":"r"}`
	})
	ids := make([]string, 0, 130)
	for i := range 130 {
		ids = append(ids, fmt.Sprintf("asc-%03d", i))
	}
	_, err := fetchTkeLaunchConfigs(autoscalingClient(t, api), ids)
	require.NoError(t, err)
	require.Len(t, api.calls, 2)
	assert.Len(t, api.calls[0].params["LaunchConfigurationIds"], 100)
	assert.Len(t, api.calls[1].params["LaunchConfigurationIds"], 30)

	// Synthetic: a cluster without node pools asks nothing.
	api = newFakeAPI(t, func(string, map[string]any) string { return `{}` })
	configs, err := fetchTkeLaunchConfigs(autoscalingClient(t, api), nil)
	require.NoError(t, err)
	assert.Empty(t, configs)
	assert.Empty(t, api.calls)
}

func TestNewTkeLaunchConfigAbsentValues(t *testing.T) {
	// Synthetic: a launch configuration that reports nothing beyond a single
	// instance type; no target showed this. A setting the API did not report
	// is null, so that a check on it cannot pass unmeasured.
	lc := newTkeLaunchConfig(&autoscaling.LaunchConfiguration{InstanceType: strPtr("S5.MEDIUM4")})
	assert.Nil(t, lc.publicIPAssigned, "no internet settings is null, not a measured false")
	assert.Nil(t, lc.internetMaxBandwidth)
	assert.Nil(t, lc.systemDiskEncrypted)
	assert.Nil(t, lc.securityServiceEnabled)
	assert.Nil(t, lc.monitorServiceEnabled)
	assert.False(t, lc.hasUserData)
	assert.Empty(t, lc.securityGroupIDs)
	assert.Empty(t, lc.keyIDs)
	assert.Equal(t, []string{"S5.MEDIUM4"}, lc.instanceTypes, "the single instance type is used when no list is given")

	// Synthetic: internet settings and services present, their values not.
	lc = newTkeLaunchConfig(&autoscaling.LaunchConfiguration{
		InternetAccessible: &autoscaling.InternetAccessible{},
		EnhancedService:    &autoscaling.EnhancedService{SecurityService: &autoscaling.RunSecurityServiceEnabled{}},
		LoginSettings:      &autoscaling.LimitedLoginSettings{},
		SystemDisk:         &autoscaling.SystemDisk{},
	})
	assert.Nil(t, lc.publicIPAssigned)
	assert.Nil(t, lc.securityServiceEnabled)
	assert.Nil(t, lc.systemDiskEncrypted)
	assert.Empty(t, lc.keyIDs)

	// Synthetic: nodes without a public address.
	lc = newTkeLaunchConfig(&autoscaling.LaunchConfiguration{InternetAccessible: &autoscaling.InternetAccessible{
		PublicIpAssigned: common.BoolPtr(false), InternetMaxBandwidthOut: common.Uint64Ptr(0),
	}})
	require.NotNil(t, lc.publicIPAssigned)
	assert.False(t, *lc.publicIPAssigned)
	require.NotNil(t, lc.internetMaxBandwidth)
	assert.Equal(t, int64(0), *lc.internetMaxBandwidth)
}

func TestTkeFlag(t *testing.T) {
	// Synthetic: the 0 and 1 the API uses for a boolean, and none.
	assert.Nil(t, tkeFlag(nil))
	assert.False(t, *tkeFlag(common.Int64Ptr(0)))
	assert.True(t, *tkeFlag(common.Int64Ptr(1)))
}

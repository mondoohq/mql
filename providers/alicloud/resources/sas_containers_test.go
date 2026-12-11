// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeSasContainerClusters(t *testing.T, body string) []*sasclient.DescribeGroupedContainerInstancesResponseBodyGroupedContainerInstanceList {
	t.Helper()
	var resp sasclient.DescribeGroupedContainerInstancesResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	return resp.GroupedContainerInstanceList
}

func TestSasContainerClusterArgs(t *testing.T) {
	t.Run("multi-cloud entry", func(t *testing.T) {
		// Synthetic: field names and values from the API reference examples; no target showed this.
		list := decodeSasContainerClusters(t, `{"GroupedContainerInstanceList":[{
			"ClusterId":"cf3824769c85441b4bf3xxxx","ClusterName":"test","ClusterType":"ManagedKubernetes",
			"CusterState":"running","ClusterKind":"MANAGED","ClusterProduct":"EKS","SourceType":"MULTICLOUD",
			"Vendor":7,"RegionId":"cn-hangzhou","ProviderAccountId":"123456789012",
			"ProviderClusterId":"arn:aws-cn:eks:cn-north-1:123456789012:cluster/example-cluster",
			"ProviderRegionId":"cn-north-1","CreateTime":1600076893000,
			"AgentInstallState":"DETECTED","AgentInstallSupported":true,"InstallUnsupportedReason":"",
			"HostCount":5,"InstalledHostCount":3,"NodeCount":2,
			"AuditLogStatus":"UNSUPPORTED","AuditLogSupport":"UNSUPPORTED_CURRENT_PHASE",
			"RiskAssessmentState":"ASSESSED","RiskStatus":"YES","RiskLevel":"high",
			"VulCount":4,"AlarmCount":1,"HcCount":20}]}`)
		require.Len(t, list, 1)
		args := sasContainerClusterArgs(list[0])

		assert.Equal(t, "alicloud.sas.containerCluster/cf3824769c85441b4bf3xxxx", args["__id"].Value)
		assert.Equal(t, "test", args["name"].Value)
		assert.Equal(t, "running", args["state"].Value)
		assert.Equal(t, "EKS", args["clusterProduct"].Value)
		assert.Equal(t, "MULTICLOUD", args["sourceType"].Value)
		assert.Equal(t, int64(7), args["vendor"].Value)
		assert.Equal(t, "arn:aws-cn:eks:cn-north-1:123456789012:cluster/example-cluster", args["providerClusterId"].Value)
		assert.Equal(t, "DETECTED", args["agentInstallState"].Value)
		assert.Equal(t, true, args["agentInstallSupported"].Value)
		assert.Equal(t, int64(5), args["hostCount"].Value)
		assert.Equal(t, int64(3), args["installedHostCount"].Value)
		assert.Equal(t, int64(2), args["nodeCount"].Value)
		assert.Equal(t, "UNSUPPORTED", args["auditLogStatus"].Value)
		assert.Equal(t, "UNSUPPORTED_CURRENT_PHASE", args["auditLogSupport"].Value)
		assert.Equal(t, "ASSESSED", args["riskAssessmentState"].Value)
		assert.Equal(t, int64(20), args["baselineCheckCount"].Value)
		created, ok := args["createTime"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.UnixMilli(1600076893000).UTC(), *created)
	})

	t.Run("unknown counts stay null", func(t *testing.T) {
		// Synthetic: an entry from the historical directory, which omits the
		// coverage fields; an unknown installedHostCount must not read as zero
		// hosts covered. No target showed this.
		list := decodeSasContainerClusters(t, `{"GroupedContainerInstanceList":[{"ClusterId":"c-1"}]}`)
		args := sasContainerClusterArgs(list[0])
		assert.Nil(t, args["installedHostCount"].Value)
		assert.Nil(t, args["hostCount"].Value)
		assert.Nil(t, args["agentInstallSupported"].Value)
		assert.Nil(t, args["createTime"].Value)
	})
}

func TestSasIsAckCluster(t *testing.T) {
	// Synthetic: no target showed this.
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"ACK source", `{"SourceType":"ACK","ClusterProduct":"ACK"}`, true},
		{"multi-cloud EKS", `{"SourceType":"MULTICLOUD","ClusterProduct":"EKS"}`, false},
		{"self-managed", `{"SourceType":"SELF_MANAGED"}`, false},
		{"self-managed ACK product is not an ACK cluster", `{"SourceType":"SELF_MANAGED","ClusterProduct":"ACK"}`, false},
		{"historical directory with ACK product", `{"ClusterProduct":"ACK"}`, true},
		{"historical directory without product", `{}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list := decodeSasContainerClusters(t, `{"GroupedContainerInstanceList":[`+tc.body+`]}`)
			assert.Equal(t, tc.want, sasIsAckCluster(list[0]))
		})
	}
	assert.False(t, sasIsAckCluster(nil))
}

func TestSasContainerPagesDone(t *testing.T) {
	// Synthetic: no target showed this.
	total := func(n int32) *sasclient.DescribeGroupedContainerInstancesResponseBodyPageInfo {
		return &sasclient.DescribeGroupedContainerInstancesResponseBodyPageInfo{TotalCount: &n}
	}
	assert.True(t, sasContainerPagesDone(1, 0, nil), "empty page ends the walk")
	assert.True(t, sasContainerPagesDone(1, 5, total(45)), "short page ends the walk")
	assert.False(t, sasContainerPagesDone(1, 20, total(45)))
	assert.False(t, sasContainerPagesDone(2, 20, total(45)))
	assert.True(t, sasContainerPagesDone(2, 20, total(40)), "full page that reaches the total ends the walk")
	assert.False(t, sasContainerPagesDone(1, 20, nil), "a full page without a total keeps walking")
}

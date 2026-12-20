// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tke "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/tke/v20180525"
)

func tkeClient(t *testing.T, api *fakeAPI) *tke.Client {
	t.Helper()
	c, err := tke.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	return c
}

func TestFetchTkeClusters(t *testing.T) {
	// Synthetic: Cluster shape from the SDK model tke/v20180525.Cluster
	// (tencentcloud-sdk-go v1.3.234).
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeClusters", action)
		return `{"TotalCount":1,"Clusters":[{"ClusterId":"cls-example1","ClusterName":"prod","ClusterVersion":"1.30.0",
			"ClusterOs":"tlinux3.1x86_64","ClusterType":"MANAGED_CLUSTER","ClusterStatus":"Running","ClusterNodeNum":3,
			"ClusterNetworkSettings":{"ClusterCIDR":"172.16.0.0/16","ServiceCIDR":"192.168.0.0/18","VpcId":"vpc-example1","KubeProxyMode":"ipvs"},
			"DeletionProtection":false,"ClusterLevel":"L5","AutoUpgradeClusterLevel":true,"ContainerRuntime":"containerd","RuntimeVersion":"1.6.9",
			"TagSpecification":[{"ResourceType":"cluster","Tags":[{"Key":"env","Value":"prod"}]}],"CreatedTime":"2024-01-01T00:00:00Z"}],"RequestId":"r"}`
	})
	clusters, err := fetchTkeClusters(tkeClient(t, api))
	require.NoError(t, err)
	require.Len(t, clusters, 1)
	args := tkeClusterArgs("ap-guangzhou", clusters[0])
	assert.Equal(t, "1.30.0", args["clusterVersion"].Value)
	assert.Equal(t, "172.16.0.0/16", args["clusterCidr"].Value)
	assert.Equal(t, "ipvs", args["kubeProxyMode"].Value)
	assert.Equal(t, int64(3), args["nodeCount"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)

	bare := tkeClusterArgs("ap-guangzhou", &tke.Cluster{ClusterId: strPtr("cls-bare")})
	assert.Equal(t, "", bare["clusterCidr"].Value, "no network settings is empty, not a panic")
}

func TestFetchTkeEndpoints(t *testing.T) {
	// Synthetic: DescribeClusterEndpoints shape from the SDK model
	// tke/v20180525.DescribeClusterEndpointsResponseParams: a public API
	// server restricted to one CIDR, behind a security group.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeClusterEndpoints", action, "only the endpoint API is called, never the one that returns credentials")
		return `{"ClusterExternalEndpoint":"203.0.113.30","ClusterIntranetEndpoint":"10.0.0.5","ClusterExternalACL":["198.51.100.0/24"],
			"SecurityGroup":"sg-apiserver","CertificationAuthority":"-----BEGIN CERTIFICATE-----","RequestId":"r"}`
	})
	ep, err := fetchTkeEndpoints(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.30", tkePublicEndpoint(ep))
	assert.Equal(t, []any{"198.51.100.0/24"}, strSlice(ep.ClusterExternalACL))

	assert.Equal(t, "", tkePublicEndpoint(&tke.DescribeClusterEndpointsResponseParams{}), "no external address is no public endpoint")
	assert.Equal(t, "cls.example.com", tkePublicEndpoint(&tke.DescribeClusterEndpointsResponseParams{ClusterExternalDomain: strPtr("cls.example.com")}))
}

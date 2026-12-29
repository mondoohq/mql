// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tke "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/tke/v20180525"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

func TestFetchTkeLogSwitches(t *testing.T) {
	// Synthetic: DescribeLogSwitches shape from the SDK model
	// tke/v20180525.Switch (tencentcloud-sdk-go v1.3.238); no target showed
	// this. The audit log is on, the event log is off, and the API could not
	// read the state of the master log.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeLogSwitches", action)
		require.Equal(t, []any{"cls-example1"}, params["ClusterIds"])
		return `{"SwitchSet":[
			{"ClusterId":"cls-other","Audit":{"Enable":false}},
			{"ClusterId":"cls-example1","Audit":{"Enable":true,"Status":"opened","TopicRegion":"ap-guangzhou"},
			 "Event":{"Enable":false,"Status":"closed"},"MasterLog":{"Enable":false,"ErrorMsg":"log service not reachable"}}],"RequestId":"r"}`
	})
	sw, err := fetchTkeLogSwitches(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	require.NotNil(t, sw)
	require.NotNil(t, tkeSwitchEnabled(sw.Audit))
	assert.True(t, *tkeSwitchEnabled(sw.Audit), "the entry of the asked cluster is read, not the first one")
	require.NotNil(t, tkeSwitchEnabled(sw.Event))
	assert.False(t, *tkeSwitchEnabled(sw.Event))
	assert.Nil(t, tkeSwitchEnabled(sw.MasterLog), "a state the API could not read is null, not false")
	assert.Nil(t, tkeSwitchEnabled(sw.Log), "an absent switch is null")
	assert.Nil(t, tkeSwitchEnabled(&tke.SwitchInfo{}), "a switch without a state is null")

	// Synthetic: an answer without an entry for the cluster.
	api = newFakeAPI(t, func(string, map[string]any) string {
		return `{"SwitchSet":[{"ClusterId":"cls-other","Audit":{"Enable":true}}],"RequestId":"r"}`
	})
	sw, err = fetchTkeLogSwitches(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	assert.Nil(t, sw, "another cluster's switches are not this cluster's")
}

func TestFetchTkeEncryptionStatus(t *testing.T) {
	// Synthetic: DescribeEncryptionStatus shape from the SDK model
	// tke/v20180525.DescribeEncryptionStatusResponseParams; no target showed
	// this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeEncryptionStatus", action)
		require.Equal(t, "cls-example1", params["ClusterId"])
		return `{"Status":"Opened","ErrorMsg":"","RequestId":"r"}`
	})
	st, err := fetchTkeEncryptionStatus(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	require.NotNil(t, tkeSecretsEncryptionEnabled(st.Status))
	assert.True(t, *tkeSecretsEncryptionEnabled(st.Status))

	// Synthetic: the status values the SDK model lists, and none.
	closed := tkeSecretsEncryptionEnabled(strPtr("Closed"))
	require.NotNil(t, closed)
	assert.False(t, *closed)
	assert.Nil(t, tkeSecretsEncryptionEnabled(strPtr("Opening")), "not encrypted yet, and not a measured false")
	assert.Nil(t, tkeSecretsEncryptionEnabled(strPtr("Closing")))
	assert.Nil(t, tkeSecretsEncryptionEnabled(nil), "no status is null, not false")
}

func TestFetchTkeAuthenticationOptions(t *testing.T) {
	// Synthetic: DescribeClusterAuthenticationOptions shape from the SDK
	// models tke/v20180525.ServiceAccountAuthenticationOptions and
	// OIDCConfigAuthenticationOptions; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeClusterAuthenticationOptions", action)
		require.Equal(t, "cls-example1", params["ClusterId"])
		return `{"ServiceAccounts":{"UseTKEDefault":false,"Issuer":"https://issuer.example.com/cls-example1",
			"JWKSURI":"https://issuer.example.com/cls-example1/openid/v1/jwks","AutoCreateDiscoveryAnonymousAuth":true},
			"OIDCConfig":{"AutoCreateOIDCConfig":true,"AutoCreateClientId":["sts.example.com"],"AutoInstallPodIdentityWebhookAddon":false},
			"LatestOperationState":"Success","RequestId":"r"}`
	})
	opts, err := fetchTkeAuthenticationOptions(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	require.NotNil(t, opts.ServiceAccounts)
	assert.Equal(t, "https://issuer.example.com/cls-example1", strVal(opts.ServiceAccounts.Issuer))
	assert.Equal(t, "https://issuer.example.com/cls-example1/openid/v1/jwks", strVal(opts.ServiceAccounts.JWKSURI))
	require.NotNil(t, opts.ServiceAccounts.AutoCreateDiscoveryAnonymousAuth)
	assert.True(t, *opts.ServiceAccounts.AutoCreateDiscoveryAnonymousAuth)
	require.NotNil(t, opts.OIDCConfig)
	require.NotNil(t, opts.OIDCConfig.AutoCreateOIDCConfig)
	assert.True(t, *opts.OIDCConfig.AutoCreateOIDCConfig)
	assert.Equal(t, []any{"sts.example.com"}, strSlice(opts.OIDCConfig.AutoCreateClientId))

	// Synthetic: a cluster that reports no authentication options.
	api = newFakeAPI(t, func(string, map[string]any) string { return `{"RequestId":"r"}` })
	opts, err = fetchTkeAuthenticationOptions(tkeClient(t, api), "cls-example1")
	require.NoError(t, err)
	assert.Nil(t, opts.ServiceAccounts)
	assert.Nil(t, opts.OIDCConfig)
}

func TestTkeDetailRefusal(t *testing.T) {
	// Synthetic: a credential without tke:DescribeEncryptionStatus, then the
	// same call permitted. The refusal is a Forbidden error naming the
	// permission, and it is not kept as the answer.
	refuse := true
	api := newFakeAPI(t, func(string, map[string]any) string {
		if refuse {
			return `{"Error":{"Code":"AuthFailure.UnauthorizedOperation","Message":"you are not authorized"},"RequestId":"r"}`
		}
		return `{"Status":"Closed","RequestId":"r"}`
	})
	client := tkeClient(t, api)
	var detail tkeDetail[tke.DescribeEncryptionStatusResponseParams]
	fetch := func() (*tke.DescribeEncryptionStatusResponseParams, error) {
		st, err := fetchTkeEncryptionStatus(client, "cls-example1")
		return st, classifyError(err, "tke:DescribeEncryptionStatus")
	}
	_, err := detail.get(fetch)
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrForbidden)

	refuse = false
	st, err := detail.get(fetch)
	require.NoError(t, err)
	assert.Equal(t, "Closed", strVal(st.Status))
	_, err = detail.get(fetch)
	require.NoError(t, err)
	assert.Len(t, api.calls, 2, "the answer is fetched once, the refusal is asked again")
}

func TestOptionalField(t *testing.T) {
	// Synthetic: a value the API reported, and one it did not.
	var set plugin.TValue[bool]
	v, err := optionalField(common.BoolPtr(false), &set)
	require.NoError(t, err)
	assert.False(t, v)
	assert.Zero(t, set.State&plugin.StateIsNull, "a reported false is false, not null")

	var unset plugin.TValue[bool]
	_, err = optionalField[bool](nil, &unset)
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, unset.State, "an unreported value is null")
}

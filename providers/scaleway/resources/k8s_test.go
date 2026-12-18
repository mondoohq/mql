// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strconv"
	"testing"

	k8s "github.com/scaleway/scaleway-sdk-go/api/k8s/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: from https://www.scaleway.com/en/developers/api/kubernetes/ (List all clusters)
const clusterJSON = `{"clusters":[{
	"id": "c-1",
	"type": "kapsule",
	"name": "prod",
	"status": "ready",
	"version": "1.30.4",
	"region": "fr-par",
	"organization_id": "org",
	"project_id": "proj",
	"tags": ["prod"],
	"cni": "cilium",
	"description": "",
	"cluster_url": "https://c-1.api.k8s.fr-par.scw.cloud:6443",
	"dns_wildcard": "*.c-1.nodes.k8s.fr-par.scw.cloud",
	"created_at": "2024-01-10T12:00:00Z",
	"updated_at": "2024-06-10T12:00:00Z",
	"auto_upgrade": {"enabled": true, "maintenance_window": {"start_hour": 3, "day": "sunday"}},
	"upgrade_available": true,
	"feature_gates": [],
	"admission_plugins": ["AlwaysPullImages"],
	"open_id_connect_config": {"issuer_url": "", "client_id": "", "username_claim": "", "username_prefix": "", "groups_claim": [], "groups_prefix": "", "required_claim": []},
	"apiserver_cert_sans": [],
	"private_network_id": "pn-1",
	"iam_nodes_group_id": "grp-nodes",
	"pod_cidr": "100.64.0.0/15",
	"service_cidr": "10.32.0.0/20"
}],"total_count":1}`

func TestClusterArgs(t *testing.T) {
	var resp k8s.ListClustersResponse
	require.NoError(t, json.Unmarshal([]byte(clusterJSON), &resp))
	require.Len(t, resp.Clusters, 1)
	c := resp.Clusters[0]

	args := clusterArgs(c)
	assert.Equal(t, "scaleway.k8s.cluster/fr-par/c-1", args["__id"].Value)
	assert.Equal(t, "1.30.4", args["version"].Value)
	assert.Equal(t, true, args["autoUpgradeEnabled"].Value)
	assert.Equal(t, int64(3), args["autoUpgradeMaintenanceWindowStartHour"].Value)
	assert.Equal(t, "sunday", args["autoUpgradeMaintenanceWindowDay"].Value)
	assert.Equal(t, "cilium", args["cni"].Value)
	assert.Equal(t, "https://c-1.api.k8s.fr-par.scw.cloud:6443", args["apiserverUrl"].Value)
	assert.Equal(t, []any{"AlwaysPullImages"}, args["admissionPlugins"].Value)
	assert.Equal(t, "100.64.0.0/15", args["podCidr"].Value)
	// The API sends an empty OIDC block for a cluster without OIDC.
	assert.Equal(t, llx.NilData, args["openIdConnectConfig"])

	// Synthetic: a cluster with OIDC configured; no target showed this.
	c.OpenIDConnectConfig.IssuerURL = "https://idp.example.com"
	c.OpenIDConnectConfig.ClientID = "kapsule"
	c.OpenIDConnectConfig.GroupsClaim = []string{"groups"}
	oidc := clusterArgs(c)["openIdConnectConfig"].Value.(map[string]any)
	assert.Equal(t, "https://idp.example.com", oidc["issuerUrl"])
	assert.Equal(t, []any{"groups"}, oidc["groupsClaim"])

	// Synthetic: no auto-upgrade block; no target showed this.
	c.AutoUpgrade = nil
	args = clusterArgs(c)
	assert.Equal(t, false, args["autoUpgradeEnabled"].Value)
	assert.Equal(t, llx.NilData, args["autoUpgradeMaintenanceWindowStartHour"], "no window is unknown, not midnight")
	assert.Equal(t, llx.NilData, args["autoUpgradeMaintenanceWindowDay"])
}

func TestClusterACL(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/kubernetes/ (List ACLs)
	var resp k8s.ListClusterACLRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"rules":[
		{"id":"a1","ip":"203.0.113.0/24","description":"office","region":"fr-par"},
		{"id":"a2","scaleway_ranges":true,"description":"scaleway","region":"fr-par"}
	],"total_count":2}`), &resp))

	dicts := aclRulesToDicts(resp.Rules)
	require.Len(t, dicts, 2)
	assert.Equal(t, map[string]any{"ip": "203.0.113.0/24", "scalewayRanges": false, "description": "office"}, dicts[0])
	assert.Equal(t, map[string]any{"ip": "", "scalewayRanges": true, "description": "scaleway"}, dicts[1])
	assert.False(t, aclOpenToInternet(resp.Rules))

	// Synthetic: the open rule; no target showed this.
	var open k8s.ListClusterACLRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"rules":[{"id":"a3","ip":"0.0.0.0/0","description":"allow all"}]}`), &open))
	assert.True(t, aclOpenToInternet(open.Rules))
	var open6 k8s.ListClusterACLRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"rules":[{"id":"a4","ip":"::/0","description":"allow all IPv6"}]}`), &open6))
	assert.True(t, aclOpenToInternet(open6.Rules))
	assert.False(t, aclOpenToInternet(nil))
}

func TestPoolArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/kubernetes/ (List all the pools in a cluster)
	var resp k8s.ListPoolsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"pools":[{
		"id": "p-1",
		"cluster_id": "c-1",
		"name": "default",
		"status": "ready",
		"version": "1.30.4",
		"node_type": "PRO2-S",
		"autoscaling": true,
		"size": 3,
		"min_size": 2,
		"max_size": 5,
		"container_runtime": "containerd",
		"autohealing": true,
		"tags": [],
		"kubelet_args": {"maxPods": "110"},
		"upgrade_policy": {"max_unavailable": 1, "max_surge": 0},
		"zone": "fr-par-1",
		"root_volume_type": "sbs_15k",
		"root_volume_size": 20000000000,
		"public_ip_disabled": true,
		"security_group_id": "sg-1",
		"labels": {"tier": "web"},
		"taints": [{"key": "dedicated", "value": "web", "effect": "NoSchedule"}],
		"region": "fr-par"
	}],"total_count":1}`), &resp))
	require.Len(t, resp.Pools, 1)

	args := poolArgs(resp.Pools[0])
	assert.Equal(t, "PRO2-S", args["nodeType"].Value)
	assert.Equal(t, int64(3), args["size"].Value)
	assert.Equal(t, int64(5), args["maxSize"].Value)
	assert.Equal(t, true, args["publicIpDisabled"].Value)
	assert.Equal(t, int64(20), args["rootVolumeSizeGb"].Value)
	assert.Equal(t, int64(1), args["upgradePolicyMaxUnavailable"].Value)
	assert.Equal(t, map[string]any{"maxPods": "110"}, args["kubeletArgs"].Value)
	assert.Equal(t, []any{map[string]any{"key": "dedicated", "value": "web", "effect": "NoSchedule"}}, args["taints"].Value)

	// Synthetic: no root volume size or upgrade policy; no target showed this.
	resp.Pools[0].RootVolumeSize = nil
	resp.Pools[0].UpgradePolicy = nil
	args = poolArgs(resp.Pools[0])
	assert.Equal(t, llx.NilData, args["rootVolumeSizeGb"], "an absent size is null, not 0")
	assert.Equal(t, llx.NilData, args["upgradePolicyMaxUnavailable"], "an absent policy is null, not 0")
	assert.Equal(t, llx.NilData, args["upgradePolicyMaxSurge"])
}

func TestFindVersion(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/kubernetes/ (List all available versions)
	var resp k8s.ListVersionsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"versions":[
		{"name":"1.31.2","label":"Kubernetes 1.31.2","region":"fr-par","released_at":"2024-11-01T00:00:00Z","deprecated_at":null,"end_of_life_at":null},
		{"name":"1.30.4","label":"Kubernetes 1.30.4","region":"fr-par","released_at":"2024-08-01T00:00:00Z","deprecated_at":"2025-08-01T00:00:00Z","end_of_life_at":"2025-11-01T00:00:00Z"}
	]}`), &resp))

	v := findVersion(resp.Versions, "1.30.4")
	require.NotNil(t, v)
	assert.Equal(t, 2025, v.EndOfLifeAt.Year())
	assert.Nil(t, findVersion(resp.Versions, "1.31.2").EndOfLifeAt, "a current version has no end-of-life date")
	assert.Nil(t, findVersion(resp.Versions, "1.24.0"), "a version the catalog dropped is not found")
}

func TestPrivateNetworkK8sClusters(t *testing.T) {
	// Synthetic: two clusters on one Private Network, one on another, one on none.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	clusters := []any{}
	for i, pn := range []string{"pn-1", "pn-2", "pn-1", ""} {
		id := "c" + strconv.Itoa(i)
		res, err := CreateResource(runtime, "scaleway.k8s.cluster", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.k8s.cluster/fr-par/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		res.(*mqlScalewayK8sCluster).cachePrivateNetworkID = pn
		clusters = append(clusters, res)
	}
	rt.K8sClusters = plugin.TValue[[]any]{Data: clusters, State: plugin.StateIsSet}

	pn, err := CreateResource(runtime, "scaleway.vpc.privateNetwork", map[string]*llx.RawData{
		"__id": llx.StringData("scaleway.vpc.privateNetwork/fr-par/pn-1"),
		"id":   llx.StringData("pn-1"),
	})
	require.NoError(t, err)
	got, err := pn.(*mqlScalewayVpcPrivateNetwork).k8sClusters()
	require.NoError(t, err)
	assert.Equal(t, []any{clusters[0], clusters[2]}, got)
}

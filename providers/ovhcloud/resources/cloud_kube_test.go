// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kubeRoutes adds two clusters to cloudRoutes: "open" has no IP
// restriction and no OIDC, "locked" restricts its API server, uses OIDC and
// sits on the private network.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json (cloud.kube.Cluster,
// cloud.kube.NodePool, cloud.kube.OpenIdConnect, ipBlock[]); no target showed this.
func kubeRoutes() map[string]apiRoute {
	r := cloudRoutes()
	k := "/cloud/project/" + testProject + "/kube"
	r[k] = ok(`["k-open","k-locked"]`)
	r[k+"/k-open"] = ok(`{"id":"k-open","name":"dev","region":"GRA11","version":"1.29","status":"READY","plan":"free",
		"updatePolicy":"NEVER_UPDATE","isUpToDate":false,"controlPlaneIsUpToDate":false,"nextUpgradeVersions":["1.30"],
		"url":"abc.c1.gra.k8s.ovh.net","nodesUrl":"abc.nodes.c1.gra.k8s.ovh.net","kubeProxyMode":"iptables",
		"privateNetworkId":null,"auditLogsSubscribed":false,"customization":null,
		"createdAt":"2023-01-01T00:00:00Z","updatedAt":"2024-01-01T00:00:00Z"}`)
	r[k+"/k-open/ipRestrictions"] = ok(`[]`)
	r[k+"/k-open/nodepool"] = ok(`[]`)
	r[k+"/k-locked"] = ok(`{"id":"k-locked","name":"prod","region":"GRA11","version":"1.31","status":"READY","plan":"standard",
		"updatePolicy":"ALWAYS_UPDATE","isUpToDate":true,"controlPlaneIsUpToDate":true,"nextUpgradeVersions":[],
		"url":"def.c1.gra.k8s.ovh.net","nodesUrl":"def.nodes.c1.gra.k8s.ovh.net","kubeProxyMode":"ipvs",
		"privateNetworkId":"net-os-gra11","nodesSubnetId":"sub-1","loadBalancersSubnetId":"sub-2","auditLogsSubscribed":true,
		"customization":{"apiServer":{"admissionPlugins":{"enabled":["NodeRestriction","AlwaysPullImages"],"disabled":[]}}},
		"createdAt":"2023-06-01T00:00:00Z","updatedAt":"2024-06-01T00:00:00Z"}`)
	r[k+"/k-locked/ipRestrictions"] = ok(`["203.0.113.0/24"]`)
	r[k+"/k-locked/openIdConnect"] = ok(`{"issuerUrl":"https://idp.example.com","clientId":"kube","usernameClaim":"email",
		"groupsClaim":["groups"],"caContent":"LS0tLS1CRUdJTi...","signingAlgorithms":["RS256"]}`)
	r[k+"/k-locked/nodepool"] = ok(`[{"id":"np-1","name":"workers","flavor":"b3-8","desiredNodes":3,"minNodes":2,"maxNodes":6,
		"currentNodes":3,"availableNodes":3,"autoscale":true,"antiAffinity":true,"monthlyBilled":false,
		"availabilityZones":["eu-west-gra-a"],"status":"READY","createdAt":"2023-06-01T00:00:00Z","updatedAt":"2024-06-01T00:00:00Z"}]`)
	return r
}

func TestKubeClusters(t *testing.T) {
	runtime, _ := newTestRuntime(t, kubeRoutes())
	clusters := newProject(t, runtime).GetKubeClusters()
	require.NoError(t, clusters.Error)
	require.Len(t, clusters.Data, 2)

	open := clusters.Data[0].(*mqlOvhcloudCloudProjectKube)
	assert.Equal(t, "NEVER_UPDATE", open.UpdatePolicy.Data)
	assert.Equal(t, []any{"1.30"}, open.NextUpgradeVersions.Data)
	assert.Nil(t, open.Customization.Data)
	assert.Empty(t, open.EnabledAdmissionPlugins.Data)
	public := open.GetIsApiServerPublic()
	require.NoError(t, public.Error)
	assert.True(t, public.Data)
	oidc := open.GetOpenIdConnect()
	require.NoError(t, oidc.Error)
	assert.True(t, open.OpenIdConnect.IsNull())
	net := open.GetPrivateNetwork()
	require.NoError(t, net.Error)
	assert.True(t, open.PrivateNetwork.IsNull())

	locked := clusters.Data[1].(*mqlOvhcloudCloudProjectKube)
	assert.Equal(t, []any{"NodeRestriction", "AlwaysPullImages"}, locked.EnabledAdmissionPlugins.Data)
	ips := locked.GetAllowedIpRanges()
	require.NoError(t, ips.Error)
	assert.Equal(t, []any{"203.0.113.0/24"}, ips.Data)
	public = locked.GetIsApiServerPublic()
	require.NoError(t, public.Error)
	assert.False(t, public.Data)

	oidc = locked.GetOpenIdConnect()
	require.NoError(t, oidc.Error)
	d := oidc.Data.(map[string]any)
	assert.Equal(t, "https://idp.example.com", d["issuerUrl"])
	assert.Equal(t, true, d["hasCaContent"])
	assert.NotContains(t, d, "caContent")

	net = locked.GetPrivateNetwork()
	require.NoError(t, net.Error)
	require.NotNil(t, net.Data)
	assert.Equal(t, "backend", net.Data.Name.Data)

	pools := locked.GetNodepools()
	require.NoError(t, pools.Error)
	require.Len(t, pools.Data, 1)
	pool := pools.Data[0].(*mqlOvhcloudCloudProjectKubeNodepool)
	assert.Equal(t, int64(6), pool.MaxNodes.Data)
	assert.True(t, pool.Autoscale.Data)
}

func TestIsAPIServerPublic(t *testing.T) {
	// Synthetic: ipRestrictions values (ipBlock[]); no target showed this.
	assert.True(t, isAPIServerPublic(nil))
	assert.True(t, isAPIServerPublic([]string{"10.0.0.0/8", "0.0.0.0/0"}))
	assert.False(t, isAPIServerPublic([]string{"10.0.0.0/8"}))
}

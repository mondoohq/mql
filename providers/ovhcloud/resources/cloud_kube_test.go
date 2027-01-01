// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// kubeRoutes adds two clusters to cloudRoutes: "open" has no IP
// restriction and no OIDC, "locked" restricts its API server, uses OIDC and
// sits on the private network with a private network configuration, an IP
// allocation policy, two node pools and three nodes that the node list
// returns in two pages.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json (cloud.kube.Cluster,
// cloud.kube.PrivateNetworkConfiguration, cloud.ProjectKubeIpAllocationPolicy,
// cloud.kube.NodePool, cloud.kube.Node, cloud.kube.OpenIdConnect, ipBlock[]);
// no target showed this.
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
	r[k+"/k-open/node"] = ok(`[]`)
	r[k+"/k-locked"] = ok(`{"id":"k-locked","name":"prod","region":"GRA11","version":"1.31","status":"READY","plan":"standard",
		"updatePolicy":"ALWAYS_UPDATE","isUpToDate":true,"controlPlaneIsUpToDate":true,"nextUpgradeVersions":[],
		"url":"def.c1.gra.k8s.ovh.net","nodesUrl":"def.nodes.c1.gra.k8s.ovh.net","kubeProxyMode":"ipvs",
		"privateNetworkId":"net-os-gra11","nodesSubnetId":"sub-1","loadBalancersSubnetId":"sub-2","auditLogsSubscribed":true,
		"privateNetworkConfiguration":{"defaultVrackGateway":"10.0.0.1","privateNetworkRoutingAsDefault":true},
		"ipAllocationPolicy":{"podsIpv4Cidr":"10.2.0.0/16","servicesIpv4Cidr":"10.3.0.0/16"},
		"customization":{"apiServer":{"admissionPlugins":{"enabled":["NodeRestriction","AlwaysPullImages"],"disabled":[]}}},
		"createdAt":"2023-06-01T00:00:00Z","updatedAt":"2024-06-01T00:00:00Z"}`)
	r[k+"/k-locked/ipRestrictions"] = ok(`["203.0.113.0/24"]`)
	r[k+"/k-locked/openIdConnect"] = ok(`{"issuerUrl":"https://idp.example.com","clientId":"kube","usernameClaim":"email",
		"groupsClaim":["groups"],"caContent":"LS0tLS1CRUdJTi...","signingAlgorithms":["RS256"]}`)
	r[k+"/k-locked/nodepool"] = ok(`[{"id":"np-1","name":"workers","flavor":"b3-8","desiredNodes":3,"minNodes":2,"maxNodes":6,
		"currentNodes":3,"availableNodes":3,"autoscale":true,"antiAffinity":true,"monthlyBilled":false,
		"availabilityZones":["eu-west-gra-a"],"status":"READY","upToDateNodes":1,"sizeStatus":"UNDER_CAPACITY",
		"attachFloatingIps":{"enabled":true},
		"autoscaling":{"scaleDownUnneededTimeSeconds":600,"scaleDownUnreadyTimeSeconds":1200,"scaleDownUtilizationThreshold":0.5},
		"template":{"metadata":{"annotations":{"owner":"platform"},"finalizers":[],"labels":{"tier":"backend"}},
			"spec":{"taints":[{"key":"dedicated","value":"batch","effect":"NoSchedule"}],"unschedulable":false}},
		"createdAt":"2023-06-01T00:00:00Z","updatedAt":"2024-06-01T00:00:00Z"},
		{"id":"np-2","name":"bare","flavor":"b3-8","desiredNodes":1,"minNodes":0,"maxNodes":1,
		"currentNodes":1,"availableNodes":1,"autoscale":false,"antiAffinity":false,"monthlyBilled":false,
		"availabilityZones":null,"status":"READY","upToDateNodes":1,"sizeStatus":"CAPACITY_OK",
		"createdAt":"2023-06-01T00:00:00Z","updatedAt":"2024-06-01T00:00:00Z"}]`)
	// The first page names the cursor of the second one. node-a runs on the
	// instance i-web of cloudRoutes, node-b names no instance and node-c an
	// instance and a node pool that the project and cluster do not list.
	r[k+"/k-locked/node"] = apiRoute{status: 200, next: "page-2", body: `[
		{"id":"node-a","name":"workers-node-a","flavor":"b3-8","version":"1.31.4","status":"READY","isUpToDate":true,
		 "nodePoolId":"np-1","instanceId":"i-web","projectId":"` + testProject + `",
		 "createdAt":"2024-01-01T00:00:00Z","deployedAt":"2024-01-01T00:05:00Z","updatedAt":"2024-06-01T00:00:00Z"},
		{"id":"node-b","name":"workers-node-b","flavor":"b3-8","version":"1.31.1","status":"INSTALLING","isUpToDate":false,
		 "nodePoolId":"np-1","instanceId":null,"projectId":"` + testProject + `",
		 "createdAt":"2024-06-01T00:00:00Z","deployedAt":null,"updatedAt":"2024-06-01T00:00:00Z"}]`}
	r[k+"/k-locked/node#page-2"] = ok(`[
		{"id":"node-c","name":"bare-node-c","flavor":"b3-8","version":"1.31.4","status":"READY","isUpToDate":true,
		 "nodePoolId":"np-gone","instanceId":"i-gone","projectId":"` + testProject + `",
		 "createdAt":"2024-01-01T00:00:00Z","deployedAt":"2024-01-01T00:05:00Z","updatedAt":"2024-06-01T00:00:00Z"}]`)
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
	require.Len(t, pools.Data, 2)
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

func TestKubePrivateNetworkConfiguration(t *testing.T) {
	runtime, _ := newTestRuntime(t, kubeRoutes())
	clusters := newProject(t, runtime).GetKubeClusters()
	require.NoError(t, clusters.Error)
	require.Len(t, clusters.Data, 2)

	// Synthetic: a cluster without privateNetworkConfiguration and
	// ipAllocationPolicy; no target showed this. Every field is null, not an
	// empty string or false.
	open := clusters.Data[0].(*mqlOvhcloudCloudProjectKube)
	assert.True(t, open.DefaultVrackGateway.IsNull())
	assert.True(t, open.PrivateNetworkRoutingAsDefault.IsNull())
	assert.True(t, open.PodsIpv4Cidr.IsNull())
	assert.True(t, open.ServicesIpv4Cidr.IsNull())

	// Synthetic: both blocks set; no target showed this.
	locked := clusters.Data[1].(*mqlOvhcloudCloudProjectKube)
	assert.Equal(t, "10.0.0.1", locked.DefaultVrackGateway.Data)
	assert.False(t, locked.PrivateNetworkRoutingAsDefault.IsNull())
	assert.True(t, locked.PrivateNetworkRoutingAsDefault.Data)
	assert.Equal(t, "10.2.0.0/16", locked.PodsIpv4Cidr.Data)
	assert.Equal(t, "10.3.0.0/16", locked.ServicesIpv4Cidr.Data)
}

func TestKubePrivateNetworkConfigurationPartial(t *testing.T) {
	// Synthetic: a configuration with a disabled gateway (empty string) and
	// no privateNetworkRoutingAsDefault, and a policy with one CIDR only; no
	// target showed this. The gateway stays an empty string, the unset
	// values are null.
	var rec kubeClusterRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id":"k-1",
		"privateNetworkConfiguration":{"defaultVrackGateway":"","privateNetworkRoutingAsDefault":null},
		"ipAllocationPolicy":{"podsIpv4Cidr":"10.2.0.0/16","servicesIpv4Cidr":null}}`), &rec))
	gw := rec.PrivateNetworkConfig.defaultVrackGateway()
	assert.Equal(t, "", gw.Value)
	assert.Equal(t, llx.NilData, rec.PrivateNetworkConfig.routingAsDefault())
	assert.Equal(t, "10.2.0.0/16", rec.IPAllocationPolicy.pods().Value)
	assert.Equal(t, llx.NilData, rec.IPAllocationPolicy.services())

	// Synthetic: routing explicitly off is false, not null.
	require.NoError(t, json.Unmarshal([]byte(`{"privateNetworkConfiguration":{"defaultVrackGateway":"10.0.0.1","privateNetworkRoutingAsDefault":false}}`), &rec))
	assert.Equal(t, false, rec.PrivateNetworkConfig.routingAsDefault().Value)
}

func TestKubeNodepoolSettings(t *testing.T) {
	runtime, _ := newTestRuntime(t, kubeRoutes())
	clusters := newProject(t, runtime).GetKubeClusters()
	require.NoError(t, clusters.Error)
	pools := clusters.Data[1].(*mqlOvhcloudCloudProjectKube).GetNodepools()
	require.NoError(t, pools.Error)
	require.Len(t, pools.Data, 2)

	// Synthetic: a pool with floating IP, autoscaling and template blocks;
	// no target showed this.
	workers := pools.Data[0].(*mqlOvhcloudCloudProjectKubeNodepool)
	assert.Equal(t, int64(1), workers.UpToDateNodes.Data)
	assert.Equal(t, "UNDER_CAPACITY", workers.SizeStatus.Data)
	assert.True(t, workers.FloatingIpAttachmentEnabled.Data)
	assert.Equal(t, int64(600), workers.ScaleDownUnneededSeconds.Data)
	assert.Equal(t, int64(1200), workers.ScaleDownUnreadySeconds.Data)
	assert.Equal(t, 0.5, workers.ScaleDownUtilizationThreshold.Data)
	assert.Equal(t, map[string]any{"tier": "backend"}, workers.Labels.Data)
	assert.Equal(t, map[string]any{"owner": "platform"}, workers.Annotations.Data)
	assert.Equal(t, []any{map[string]any{"key": "dedicated", "value": "batch", "effect": "NoSchedule"}}, workers.Taints.Data)
	assert.False(t, workers.Unschedulable.IsNull())
	assert.False(t, workers.Unschedulable.Data)

	// Synthetic: a pool without those blocks; no target showed this. Each
	// field is null, never false, zero or an empty map.
	bare := pools.Data[1].(*mqlOvhcloudCloudProjectKubeNodepool)
	assert.Equal(t, "CAPACITY_OK", bare.SizeStatus.Data)
	assert.True(t, bare.FloatingIpAttachmentEnabled.IsNull())
	assert.True(t, bare.ScaleDownUnneededSeconds.IsNull())
	assert.True(t, bare.ScaleDownUnreadySeconds.IsNull())
	assert.True(t, bare.ScaleDownUtilizationThreshold.IsNull())
	assert.True(t, bare.Labels.IsNull())
	assert.True(t, bare.Annotations.IsNull())
	assert.True(t, bare.Taints.IsNull())
	assert.True(t, bare.Unschedulable.IsNull())
}

func TestNodePoolTemplateWithoutSpecOrMetadata(t *testing.T) {
	// Synthetic: a template with a metadata block only, and one with a spec
	// block that lists no taint; no target showed this.
	var rec nodePoolRecord
	require.NoError(t, json.Unmarshal([]byte(`{"template":{"metadata":{"annotations":{},"finalizers":[],"labels":{}}}}`), &rec))
	assert.Equal(t, map[string]any{}, rec.Template.labels().Value)
	assert.Equal(t, llx.NilData, rec.Template.taints())
	assert.Equal(t, llx.NilData, rec.Template.unschedulable())

	rec = nodePoolRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"template":{"spec":{"taints":[],"unschedulable":true}},"attachFloatingIps":{"enabled":false}}`), &rec))
	assert.Equal(t, llx.NilData, rec.Template.labels())
	assert.Equal(t, llx.NilData, rec.Template.annotations())
	assert.Equal(t, []any{}, rec.Template.taints().Value)
	assert.Equal(t, true, rec.Template.unschedulable().Value)
	assert.Equal(t, false, rec.floatingIPAttachment().Value)
}

func TestKubeNodes(t *testing.T) {
	runtime, api := newTestRuntime(t, kubeRoutes())
	project := newProject(t, runtime)
	clusters := project.GetKubeClusters()
	require.NoError(t, clusters.Error)
	locked := clusters.Data[1].(*mqlOvhcloudCloudProjectKube)
	base := "/cloud/project/" + testProject + "/kube/k-locked"

	// Synthetic: a node list in two pages; no target showed this.
	nodes := locked.GetNodes()
	require.NoError(t, nodes.Error)
	require.Len(t, nodes.Data, 3)
	a := nodes.Data[0].(*mqlOvhcloudCloudProjectKubeNode)
	b := nodes.Data[1].(*mqlOvhcloudCloudProjectKubeNode)
	c := nodes.Data[2].(*mqlOvhcloudCloudProjectKubeNode)

	assert.Equal(t, "workers-node-a", a.Name.Data)
	assert.Equal(t, "b3-8", a.Flavor.Data)
	assert.Equal(t, "1.31.4", a.Version.Data)
	assert.Equal(t, "READY", a.Status.Data)
	assert.True(t, a.UpToDate.Data)
	require.NotNil(t, a.DeployedAt.Data)
	assert.Equal(t, "2024-01-01T00:05:00Z", a.DeployedAt.Data.UTC().Format("2006-01-02T15:04:05Z"))
	assert.Equal(t, "INSTALLING", b.Status.Data)
	assert.False(t, b.UpToDate.Data)
	assert.Nil(t, b.DeployedAt.Data)
	assert.Equal(t, "node-c", c.Id.Data)

	// The pool and the instance are the cached resources of the cluster and
	// the project, not copies.
	pools := locked.GetNodepools()
	require.NoError(t, pools.Error)
	workers := pools.Data[0].(*mqlOvhcloudCloudProjectKubeNodepool)
	pool := a.GetNodepool()
	require.NoError(t, pool.Error)
	assert.Same(t, workers, pool.Data)
	instances := project.GetInstances()
	require.NoError(t, instances.Error)
	inst := a.GetInstance()
	require.NoError(t, inst.Error)
	assert.Same(t, instances.Data[0].(*mqlOvhcloudCloudProjectInstance), inst.Data)

	// Synthetic: a node without instance, and a node naming an instance and
	// a pool that are not listed; no target showed this. Both resolve to
	// null without an error.
	inst = b.GetInstance()
	require.NoError(t, inst.Error)
	assert.True(t, b.Instance.IsNull())
	inst = c.GetInstance()
	require.NoError(t, inst.Error)
	assert.True(t, c.Instance.IsNull())
	pool = c.GetNodepool()
	require.NoError(t, pool.Error)
	assert.True(t, c.Nodepool.IsNull())

	// A pool lists the nodes that name it, from the same node list.
	poolNodes := workers.GetNodes()
	require.NoError(t, poolNodes.Error)
	assert.Equal(t, []any{a, b}, poolNodes.Data)
	bareNodes := pools.Data[1].(*mqlOvhcloudCloudProjectKubeNodepool).GetNodes()
	require.NoError(t, bareNodes.Error)
	assert.Empty(t, bareNodes.Data)

	assert.Equal(t, 1, api.hitCount(base+"/node"))
	assert.Equal(t, 1, api.hitCount(base+"/node#page-2"))
	assert.Equal(t, 1, api.hitCount(base+"/nodepool"))
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/instance"))
}

func TestKubeNodesRefused(t *testing.T) {
	// Synthetic: a 403 without IAM details on the node list; no target showed
	// this. The refusal is an error naming the action, for the cluster and
	// for a pool that reads the same list, never an empty node list.
	routes := kubeRoutes()
	routes["/cloud/project/"+testProject+"/kube/k-locked/node"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ := newTestRuntime(t, routes)
	clusters := newProject(t, runtime).GetKubeClusters()
	require.NoError(t, clusters.Error)
	locked := clusters.Data[1].(*mqlOvhcloudCloudProjectKube)

	nodes := locked.GetNodes()
	require.ErrorIs(t, nodes.Error, llx.ErrForbidden)
	var lerr *llx.Error
	require.True(t, errors.As(nodes.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:kube/node/get"}, lerr.Permissions)

	pools := locked.GetNodepools()
	require.NoError(t, pools.Error)
	poolNodes := pools.Data[0].(*mqlOvhcloudCloudProjectKubeNodepool).GetNodes()
	require.ErrorIs(t, poolNodes.Error, llx.ErrForbidden)
}

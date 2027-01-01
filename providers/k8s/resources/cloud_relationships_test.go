// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
	corev1 "k8s.io/api/core/v1"
)

// The platform ids below are the ones the cloud providers give the same
// resources: awsec2.MondooInstanceID (os provider), MondooObjectID for an EKS
// cluster (aws), connection.NewResourcePlatformID for a GCE instance and a
// GKE cluster (gcp), MondooAzureInstanceID (azure). A change on either side
// that is not made on the other leaves every relationship unresolved.

func TestNodeHostRelationship(t *testing.T) {
	tests := []struct {
		name         string
		providerID   string
		labels       map[string]string
		account      string
		platformID   string
		resourceType string
		resourceID   string
	}{
		{
			name:         "EC2 instance, region from the zone",
			providerID:   "aws:///us-east-1a/i-0123456789abcdef0",
			account:      "123456789012",
			platformID:   "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/us-east-1/instances/i-0123456789abcdef0",
			resourceType: "aws.ec2.instance",
			resourceID:   "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0",
		},
		{
			name:         "EC2 instance in China, region from the label",
			providerID:   "aws:////i-0123456789abcdef0",
			labels:       map[string]string{"topology.kubernetes.io/region": "cn-north-1"},
			account:      "123456789012",
			platformID:   "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/cn-north-1/instances/i-0123456789abcdef0",
			resourceType: "aws.ec2.instance",
			resourceID:   "arn:aws-cn:ec2:cn-north-1:123456789012:instance/i-0123456789abcdef0",
		},
		{
			name:         "GCE instance",
			providerID:   "gce://my-project/us-central1-a/gke-prod-default-pool-1a2b3c4d-x9z8",
			platformID:   "//platformid.api.mondoo.app/runtime/gcp/compute/v1/projects/my-project/regions/us-central1-a/instance/gke-prod-default-pool-1a2b3c4d-x9z8",
			resourceType: "gcp.project.computeService.instance",
			resourceID:   "projects/my-project/zones/us-central1-a/instances/gke-prod-default-pool-1a2b3c4d-x9z8",
		},
		{
			name:         "Azure VM",
			providerID:   "azure:///subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/Prod-RG/providers/Microsoft.Compute/virtualMachines/worker-1",
			platformID:   "//platformid.api.mondoo.app/runtime/azure/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/prod-rg/providers/microsoft.compute/virtualmachines/worker-1",
			resourceType: "azure.subscription.computeService.vm",
			resourceID:   "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/Prod-RG/providers/Microsoft.Compute/virtualMachines/worker-1",
		},
		{
			name:         "Azure scale set instance",
			providerID:   "azure:///subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/MC_rg_aks_westeurope/providers/Microsoft.Compute/virtualMachineScaleSets/aks-nodepool1-12345678-vmss/virtualMachines/3",
			platformID:   "//platformid.api.mondoo.app/runtime/azure/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/mc_rg_aks_westeurope/providers/microsoft.compute/virtualmachinescalesets/aks-nodepool1-12345678-vmss/virtualmachines/3",
			resourceType: "azure.subscription.computeService.vm",
			resourceID:   "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/MC_rg_aks_westeurope/providers/Microsoft.Compute/virtualMachineScaleSets/aks-nodepool1-12345678-vmss/virtualMachines/3",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := nodeHostRelationship(nodeHost(tt.providerID, tt.labels), &distro.Result{Name: distro.Unknown, Identity: distro.Identity{Account: tt.account}})
			require.NotNil(t, r)
			require.NoError(t, r.Validate())
			assert.Equal(t, []string{tt.platformID}, r.GetAsset().GetPlatformIds())
			assert.Equal(t, tt.resourceType, r.GetResourceType())
			assert.Equal(t, tt.resourceID, r.GetResourceId())
			assert.Empty(t, r.GetKind(), "the anchored kind")
		})
	}
}

// Synthetic: labels edited on the node object name another zone and region.
func TestNodeHostFollowsTheProviderID(t *testing.T) {
	labels := map[string]string{"topology.kubernetes.io/zone": "europe-west1-b", "topology.kubernetes.io/region": "eu-west-1"}
	assert.Equal(t, "us-central1-a", nodeHost("gce://my-project/us-central1-a/node-1", labels).zone)
	assert.Equal(t, "us-east-1", nodeHost("aws:///us-east-1a/i-0123456789abcdef0", labels).region)
	assert.Equal(t, "eu-west-1", nodeHost("aws:////i-0123456789abcdef0", labels).region, "the providerID names no region")
}

func TestNodeHostRelationshipNeedsAnIdentity(t *testing.T) {
	for name, tt := range map[string]struct {
		providerID string
		account    string
	}{
		"EC2 without the cluster's account": {"aws:///us-east-1a/i-0123456789abcdef0", ""},
		"EC2 with an account that is not":   {"aws:///us-east-1a/i-0123456789abcdef0", "my-project"},
		"EC2 without a region":              {"aws:////i-0123456789abcdef0", "123456789012"},
		"kind":                              {"kind://docker/kind/kind-control-plane", "123456789012"},
		"minikube":                          {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Nil(t, nodeHostRelationship(parseNodeCloud(tt.providerID, nil), &distro.Result{Name: distro.Unknown, Identity: distro.Identity{Account: tt.account}}))
		})
	}
}

func TestNodeHostRelationshipMatchesTheClusterIdentity(t *testing.T) {
	gce := parseNodeCloud("gce://my-project/us-central1-a/node-1", nil)
	vm := parseNodeCloud("azure:///subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/node-1", nil)

	assert.NotNil(t, nodeHostRelationship(gce, &distro.Result{Name: distro.GKE, Identity: distro.Identity{Account: "my-project"}}))
	assert.Nil(t, nodeHostRelationship(gce, &distro.Result{Name: distro.GKE, Identity: distro.Identity{Account: "other-project"}}),
		"a node naming another project than its GKE cluster's")
	assert.NotNil(t, nodeHostRelationship(gce, &distro.Result{Name: distro.GKE}), "the cluster's project unknown")
	assert.NotNil(t, nodeHostRelationship(gce, nil))

	assert.NotNil(t, nodeHostRelationship(vm, &distro.Result{Name: distro.AKS, Identity: distro.Identity{Account: "00000000-0000-0000-0000-000000000001"}}))
	assert.Nil(t, nodeHostRelationship(vm, &distro.Result{Name: distro.AKS, Identity: distro.Identity{Account: "00000000-0000-0000-0000-000000000002"}}),
		"a node naming another subscription than its AKS cluster's")
}

func TestClusterHostRelationship(t *testing.T) {
	eks := clusterHostRelationship(&distro.Result{Name: distro.EKS, Identity: distro.Identity{ClusterName: "prod", Region: "eu-west-1", Account: "123456789012"}})
	require.NotNil(t, eks)
	require.NoError(t, eks.Validate())
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/aws/eks/v1/accounts/123456789012/regions/eu-west-1/cluster/prod"}, eks.GetAsset().GetPlatformIds())
	assert.Equal(t, "aws.eks.cluster", eks.GetResourceType())
	assert.Equal(t, "arn:aws:eks:eu-west-1:123456789012:cluster/prod", eks.GetResourceId())

	gke := clusterHostRelationship(&distro.Result{Name: distro.GKE, Identity: distro.Identity{ClusterName: "prod", Region: "europe-west1", Account: "my-project"}})
	require.NotNil(t, gke)
	require.NoError(t, gke.Validate())
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/gcp/gke/v1/projects/my-project/regions/europe-west1/cluster/prod"}, gke.GetAsset().GetPlatformIds())
	assert.Equal(t, "gcp.project.gkeService.cluster", gke.GetResourceType())
	assert.Equal(t, "projects/my-project/locations/europe-west1/clusters/prod", gke.GetResourceId())

	for name, d := range map[string]*distro.Result{
		"no distribution":       nil,
		"AKS":                   {Name: distro.AKS, Identity: distro.Identity{ClusterName: "prod", Region: "westeurope", Account: "00000000-0000-0000-0000-000000000001"}},
		"EKS without a name":    {Name: distro.EKS, Identity: distro.Identity{Region: "eu-west-1", Account: "123456789012"}},
		"EKS without account":   {Name: distro.EKS, Identity: distro.Identity{ClusterName: "prod", Region: "eu-west-1"}},
		"GKE without a project": {Name: distro.GKE, Identity: distro.Identity{ClusterName: "prod", Region: "europe-west1"}},
		"EKS Distro":            {Name: distro.EKSD, Identity: distro.Identity{ClusterName: "prod", Region: "eu-west-1", Account: "123456789012"}},
	} {
		assert.Nil(t, clusterHostRelationship(d), name)
	}
}

// eksNodeTestConn is an EKS cluster with two nodes on EC2 instances.
func eksNodeTestConn(staged bool, targets ...string) *namespaceDiscoveryConnection {
	conn := nodeTestConn(staged, nil, targets...)
	conn.distro = &distro.Result{Name: distro.EKS, Identity: distro.Identity{ClusterName: "prod", Region: "us-east-1", Account: "123456789012"}}
	conn.nodes[0].Spec.ProviderID = "aws:///us-east-1a/i-0000000000000000a"
	conn.nodes[1].Spec.ProviderID = "aws:///us-east-1b/i-0000000000000000b"
	return conn
}

func TestDiscoverRelatesClusterAndNodesToTheirCloudResources(t *testing.T) {
	for _, staged := range []bool{false, true} {
		inv, err := Discover(newDiscoveryTestRuntime(eksNodeTestConn(staged, DiscoveryClusters, DiscoveryNodes)), mql.Features{})
		require.NoError(t, err)

		var cluster *inventory.Asset
		for _, a := range inv.Spec.Assets {
			if a.GetPlatform().GetName() == "k8s-cluster" {
				cluster = a
			}
		}
		require.NotNil(t, cluster, "staged=%v", staged)
		require.Len(t, cluster.Relationships, 1, "staged=%v", staged)
		assert.Equal(t, "arn:aws:eks:us-east-1:123456789012:cluster/prod", cluster.Relationships[0].GetResourceId())

		nodes := map[string]*inventory.Asset{}
		for _, n := range nodesOf(inv) {
			nodes[n.Name] = n
		}
		require.Len(t, nodes, 2, "staged=%v", staged)
		require.Len(t, nodes["worker-1"].Relationships, 1, "staged=%v", staged)
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/us-east-1/instances/i-0000000000000000b"},
			nodes["worker-1"].Relationships[0].GetAsset().GetPlatformIds())
		assert.Equal(t, "aws.ec2.instance", nodes["worker-1"].Relationships[0].GetResourceType())
	}
}

func TestDiscoverRelatesNoCloudResourceWithoutAnIdentity(t *testing.T) {
	conn := nodeTestConn(false, nil, DiscoveryClusters, DiscoveryNodes)
	conn.nodes[0].Spec.ProviderID = "aws:///us-east-1a/i-0000000000000000a"
	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	for _, a := range inv.Spec.Assets {
		assert.Empty(t, a.Relationships, "%s: an unknown distribution names no account", a.Name)
	}
}

func TestDiscoverRelatesPodsToTheirNode(t *testing.T) {
	podOn := func(name, node string) corev1.Pod {
		p := newTestPod("team-a", name, "uid-"+name, nil, "nginx:1.27")
		p.Spec.NodeName = node
		return p
	}
	clusterID := shared.NewPlatformId("cluster-uid")
	nodeRef := func(inv *inventory.Inventory, pod string) []*inventory.Asset {
		for _, a := range inv.Spec.Assets {
			if a.Name != "team-a/"+pod {
				continue
			}
			var out []*inventory.Asset
			for _, r := range a.RelatedAssets {
				if r.GetPlatform().GetName() == "k8s-node" {
					out = append(out, r)
				}
			}
			return out
		}
		t.Fatalf("no asset for pod %s", pod)
		return nil
	}

	for _, staged := range []bool{false, true} {
		pods := []corev1.Pod{podOn("web", "worker-1"), podOn("pending", "")}
		inv := discoverAllStages(t, staged, pods, DiscoveryPods, DiscoveryNodes)

		refs := nodeRef(inv, "web")
		require.Len(t, refs, 1, "staged=%v", staged)
		assert.Equal(t, "worker-1", refs[0].Name)
		assert.Equal(t, []string{clusterID + "/nodes/name/worker-1"}, refs[0].PlatformIds, "the node asset's own platform id")
		var node *inventory.Asset
		for _, n := range nodesOf(inv) {
			if n.Name == "worker-1" {
				node = n
			}
		}
		require.NotNil(t, node, "staged=%v", staged)
		assert.Equal(t, node.PlatformIds, refs[0].PlatformIds)
		assert.Empty(t, nodeRef(inv, "pending"), "staged=%v: an unscheduled pod runs on no node", staged)
	}

	// A scan narrowed to namespaces discovers no nodes, so a pod relates to none.
	for _, staged := range []bool{false, true} {
		conn := nodeTestConn(staged, map[string]string{shared.OPTION_NAMESPACE: "team-a"}, DiscoveryPods, DiscoveryNodes)
		conn.pods = []corev1.Pod{podOn("web", "worker-1")}
		inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
		require.NoError(t, err)
		if staged {
			inv = discoverNamespaceStageOf(t, inv, conn.pods, DiscoveryPods, DiscoveryNodes)
		}
		assert.Empty(t, nodeRef(inv, "web"), "staged=%v", staged)
	}

	// Without the nodes target the scan makes no node assets, and a pod
	// relates to none.
	conn := nodeTestConn(false, nil, DiscoveryPods)
	conn.pods = []corev1.Pod{podOn("web", "worker-1")}
	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	assert.Empty(t, nodeRef(inv, "web"))
}

// discoverAllStages discovers the fake cluster of nodeTestConn, running the
// pods. Staged, it runs the cluster stage and then the namespace stage for
// team-a, and returns the assets of both.
func discoverAllStages(t *testing.T, staged bool, pods []corev1.Pod, targets ...string) *inventory.Inventory {
	t.Helper()
	conn := nodeTestConn(staged, nil, targets...)
	conn.pods = pods
	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	if !staged {
		return inv
	}
	nsInv := discoverNamespaceStageOf(t, inv, pods, targets...)
	inv.Spec.Assets = append(inv.Spec.Assets, nsInv.Spec.Assets...)
	return inv
}

// discoverNamespaceStageOf runs the namespace stage with the options the
// cluster stage gave the connection of team-a.
func discoverNamespaceStageOf(t *testing.T, inv *inventory.Inventory, pods []corev1.Pod, targets ...string) *inventory.Inventory {
	t.Helper()
	for _, a := range inv.Spec.Assets {
		if len(a.Connections) == 0 || a.Connections[0].Options[shared.OPTION_NAMESPACE] != "team-a" {
			continue
		}
		if _, ok := a.Connections[0].Options[shared.OPTION_NAMESPACE_STAGE]; !ok {
			continue
		}
		nsConn := nodeTestConn(true, a.Connections[0].Options, targets...)
		nsConn.pods = pods
		nsInv, err := Discover(newDiscoveryTestRuntime(nsConn), mql.Features{})
		require.NoError(t, err)
		return nsInv
	}
	t.Fatal("the cluster stage emitted no connection for team-a")
	return nil
}

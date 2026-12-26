// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const claimTestDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// claimTestPod builds a pod scheduled on nodeName whose single container
// reports imageID in its status.
func claimTestPod(name, nodeName, image, imageID string) *mqlK8sPod {
	obj := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: corev1.PodSpec{
			NodeName:   nodeName,
			Containers: []corev1.Container{{Name: "c", Image: image}},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{Name: "c", Image: image, ImageID: imageID}},
		},
	}
	p := &mqlK8sPod{}
	p.obj = obj
	p.Namespace = plugin.TValue[string]{Data: "default", State: plugin.StateIsSet}
	return p
}

func claimTestNode(name, arch string) *mqlK8sNode {
	n := &mqlK8sNode{}
	n.obj = &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{Architecture: arch}},
	}
	return n
}

// discoverClaimTestImages runs discoverContainerImages against a k8s resource
// whose pods and nodes are pre-populated, so no cluster access is involved.
func discoverClaimTestImages(t *testing.T, pods []*mqlK8sPod, nodes []*mqlK8sNode) []*inventory.Asset {
	t.Helper()
	return discoverClaimTestImagesIn(t, &mqlK8s{}, pods, nodes)
}

// claimTestClusterID is the cluster identifier discovery passes down, as the
// namespace-discovery test connection reports it.
var claimTestClusterID = shared.NewPlatformId("cluster-uid")

// discoverClaimTestImagesIn is discoverClaimTestImages on a k8s resource
// whose other lists (ReplicaSets, Jobs) the caller pre-populated.
func discoverClaimTestImagesIn(t *testing.T, k8s *mqlK8s, pods []*mqlK8sPod, nodes []*mqlK8sNode) []*inventory.Asset {
	t.Helper()
	podData := make([]any, 0, len(pods))
	for _, p := range pods {
		podData = append(podData, p)
	}
	nodeData := make([]any, 0, len(nodes))
	for _, n := range nodes {
		nodeData = append(nodeData, n)
	}
	k8s.Pods = plugin.TValue[[]any]{Data: podData, State: plugin.StateIsSet}
	k8s.Nodes = plugin.TValue[[]any]{Data: nodeData, State: plugin.StateIsSet}

	asset := &inventory.Asset{Name: "cluster", Connections: []*inventory.Config{{Type: "k8s"}}}
	conn := &namespaceDiscoveryConnection{Connection: plugin.NewConnection(1, asset), asset: asset}

	labelFilters, err := labelSelectorFilters(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)

	assets, err := discoverContainerImages(conn, &plugin.Runtime{}, &inventory.Config{Options: map[string]string{}}, claimTestClusterID, k8s, FilterOpts{}, labelFilters, FilterOpts{})
	require.NoError(t, err)
	return assets
}

func TestDiscoverContainerImagesAttachesClaims(t *testing.T) {
	resolved := "docker.io/library/nginx@" + claimTestDigest
	assets := discoverClaimTestImages(t,
		[]*mqlK8sPod{claimTestPod("p1", "node-a", "nginx:1.25", "docker-pullable://"+resolved)},
		[]*mqlK8sNode{claimTestNode("node-a", "amd64")},
	)

	require.Len(t, assets, 1)
	require.Len(t, assets[0].Claims, 1)
	claim := assets[0].Claims[0]
	assert.Equal(t, inventory.AssetClaimKindContainerImage, claim.Kind)
	assert.Equal(t, map[string]string{
		inventory.AssetClaimDigest: claimTestDigest,
		inventory.AssetClaimRef:    resolved,
		inventory.AssetClaimArch:   "amd64",
	}, claim.Claims)
}

func TestDiscoverContainerImagesMultiArch(t *testing.T) {
	resolved := "docker.io/library/nginx@" + claimTestDigest
	imageID := "docker-pullable://" + resolved
	assets := discoverClaimTestImages(t,
		[]*mqlK8sPod{
			claimTestPod("p1", "node-a", "nginx:1.25", imageID),
			claimTestPod("p2", "node-b", "nginx:1.25", imageID),
			// a second pod on an already-seen arch must not add a third claim
			claimTestPod("p3", "node-c", "nginx:1.25", imageID),
		},
		[]*mqlK8sNode{
			claimTestNode("node-a", "amd64"),
			claimTestNode("node-b", "arm64"),
			claimTestNode("node-c", "amd64"),
		},
	)

	require.Len(t, assets, 1, "same resolved image from several pods is one asset")
	archs := []string{}
	for _, c := range assets[0].Claims {
		assert.Equal(t, claimTestDigest, c.Claims[inventory.AssetClaimDigest])
		assert.Equal(t, resolved, c.Claims[inventory.AssetClaimRef])
		archs = append(archs, c.Claims[inventory.AssetClaimArch])
	}
	assert.ElementsMatch(t, []string{"amd64", "arm64"}, archs)
}

func TestDiscoverContainerImagesNoDigestNoClaim(t *testing.T) {
	cases := map[string]string{
		"stopped pod without imageID":                  "",
		"imagePullPolicy Never, bare sha without repo": claimTestDigest,
		"short digest":                  "docker-pullable://nginx@sha256:abc123",
		"uppercase hex":                 "docker-pullable://nginx@sha256:" + strings.ToUpper(claimTestDigest[len("sha256:"):]),
		"unsupported algorithm":         "docker-pullable://nginx@sha512:" + claimTestDigest[len("sha256:"):],
		"trailing garbage after digest": "docker-pullable://nginx@" + claimTestDigest + "x",
	}
	for name, imageID := range cases {
		t.Run(name, func(t *testing.T) {
			assets := discoverClaimTestImages(t,
				[]*mqlK8sPod{claimTestPod("p1", "node-a", "nginx:1.25", imageID)},
				[]*mqlK8sNode{claimTestNode("node-a", "amd64")},
			)
			require.Len(t, assets, 1)
			assert.Empty(t, assets[0].Claims)
		})
	}
}

func TestDiscoverContainerImagesUnknownArch(t *testing.T) {
	resolved := "docker.io/library/nginx@" + claimTestDigest
	imageID := "docker-pullable://" + resolved

	t.Run("node not in the node list", func(t *testing.T) {
		assets := discoverClaimTestImages(t,
			[]*mqlK8sPod{claimTestPod("p1", "ghost-node", "nginx:1.25", imageID)},
			[]*mqlK8sNode{claimTestNode("node-a", "amd64")},
		)
		require.Len(t, assets, 1)
		require.Len(t, assets[0].Claims, 1)
		assert.Equal(t, map[string]string{
			inventory.AssetClaimDigest: claimTestDigest,
			inventory.AssetClaimRef:    resolved,
		}, assets[0].Claims[0].Claims)
	})

	t.Run("unscheduled pod and node without architecture", func(t *testing.T) {
		assets := discoverClaimTestImages(t,
			[]*mqlK8sPod{
				claimTestPod("p1", "", "nginx:1.25", imageID),
				claimTestPod("p2", "node-a", "nginx:1.25", imageID),
			},
			[]*mqlK8sNode{claimTestNode("node-a", "")},
		)
		require.Len(t, assets, 1)
		require.Len(t, assets[0].Claims, 1, "arch-less claims are deduplicated")
		assert.NotContains(t, assets[0].Claims[0].Claims, inventory.AssetClaimArch)
	})
}

func TestDiscoverContainerImagesLabelsTags(t *testing.T) {
	resolved := "registry.k8s.io/kube-proxy@" + claimTestDigest
	t.Run("the tags pods run the digest by", func(t *testing.T) {
		assets := discoverClaimTestImages(t,
			[]*mqlK8sPod{
				claimTestPod("p1", "node-a", "registry.k8s.io/kube-proxy:v1.37.0", resolved),
				claimTestPod("p2", "node-b", "registry.k8s.io/kube-proxy:v1.37", resolved),
				claimTestPod("p3", "node-a", "registry.k8s.io/kube-proxy:v1.37.0", resolved),
			},
			[]*mqlK8sNode{claimTestNode("node-a", "amd64"), claimTestNode("node-b", "amd64")},
		)
		require.Len(t, assets, 1)
		assert.Equal(t, map[string]string{imageTagsLabel: "registry.k8s.io/kube-proxy:v1.37,registry.k8s.io/kube-proxy:v1.37.0"}, assets[0].Labels,
			"sorted, each once")
	})
	t.Run("no label when pods name the image by digest", func(t *testing.T) {
		assets := discoverClaimTestImages(t,
			[]*mqlK8sPod{claimTestPod("p1", "node-a", resolved, resolved)},
			[]*mqlK8sNode{claimTestNode("node-a", "amd64")},
		)
		require.Len(t, assets, 1)
		assert.Nil(t, assets[0].Labels)
	})
}

// runsTestPod is a pod in namespace shop, controlled by owner, whose container
// name reports imageID.
func runsTestPod(name, container, imageID string, owner metav1.OwnerReference) *mqlK8sPod {
	p := claimTestPod(name, "node-a", "registry.example.com/shop/app:1.2", imageID)
	obj := p.obj.(*corev1.Pod)
	obj.Namespace = "shop"
	obj.OwnerReferences = []metav1.OwnerReference{owner}
	obj.Spec.Containers[0].Name = container
	obj.Status.ContainerStatuses[0].Name = container
	p.Namespace = plugin.TValue[string]{Data: "shop", State: plugin.StateIsSet}
	return p
}

func runsTestReplicaSet(name, deployment string) *mqlK8sReplicaset {
	rs := &mqlK8sReplicaset{}
	rs.obj = &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: "shop",
		OwnerReferences: []metav1.OwnerReference{ctrlRef("apps/v1", "Deployment", deployment)},
	}}
	return rs
}

// Synthetic: two Deployments run the same digest, one of them with two
// replicas; no cluster was read for this.
func TestDiscoverContainerImagesRunsEdges(t *testing.T) {
	app := "registry.example.com/shop/app@" + claimTestDigest
	k8s := &mqlK8s{}
	k8s.Replicasets = plugin.TValue[[]any]{Data: []any{
		runsTestReplicaSet("web-7d9f", "web"),
		runsTestReplicaSet("worker-55c1", "worker"),
	}, State: plugin.StateIsSet}

	assets := discoverClaimTestImagesIn(t, k8s, []*mqlK8sPod{
		runsTestPod("web-7d9f-a", "app", app, ctrlRef("apps/v1", "ReplicaSet", "web-7d9f")),
		runsTestPod("web-7d9f-b", "app", app, ctrlRef("apps/v1", "ReplicaSet", "web-7d9f")),
		runsTestPod("worker-55c1-a", "worker", app, ctrlRef("apps/v1", "ReplicaSet", "worker-55c1")),
	}, []*mqlK8sNode{claimTestNode("node-a", "amd64")})

	require.Len(t, assets, 1, "one image asset per digest")
	got := map[string]string{}
	for _, r := range assets[0].Relationships {
		require.NoError(t, r.Validate())
		assert.Equal(t, "k8s.container", r.GetResourceType())
		require.Len(t, r.GetAsset().GetPlatformIds(), 1)
		got[r.GetResourceId()] = r.GetAsset().GetPlatformIds()[0]
	}
	assert.Equal(t, map[string]string{
		"deployment:shop:web/app":       deploymentAssetPlatformID(t, "web"),
		"deployment:shop:worker/worker": deploymentAssetPlatformID(t, "worker"),
	}, got, "one edge per (workload, container), replicas folded")
}

// Synthetic: a running reference without a digest gives neither a claim nor
// an edge.
func TestDiscoverContainerImagesNoDigestNoRunsEdge(t *testing.T) {
	assets := discoverClaimTestImages(t,
		[]*mqlK8sPod{claimTestPod("p1", "node-a", "nginx:1.25", "")},
		[]*mqlK8sNode{claimTestNode("node-a", "amd64")},
	)
	require.Len(t, assets, 1)
	assert.Empty(t, assets[0].Relationships)
}

// Synthetic: a pod without a controller is the parent itself, and its id is
// the one discoverPods gives the pod's asset.
func TestDiscoverContainerImagesBarePodRunsEdge(t *testing.T) {
	resolved := "docker.io/library/nginx@" + claimTestDigest
	assets := discoverClaimTestImages(t,
		[]*mqlK8sPod{claimTestPod("debug", "node-a", "nginx:1.25", resolved)},
		[]*mqlK8sNode{claimTestNode("node-a", "amd64")},
	)
	require.Len(t, assets, 1)
	require.Len(t, assets[0].Relationships, 1)
	r := assets[0].Relationships[0]
	assert.Equal(t, "pod:default:debug/c", r.GetResourceId())
	assert.Equal(t, []string{shared.NewWorkloadPlatformId(shared.IdPrefix, claimTestClusterID, "pod", "default", "debug", "")}, r.GetAsset().GetPlatformIds())
}

// deploymentAssetPlatformID is the platform id discoverDeployments gives the
// asset of the Deployment shop/name, so an edge's parent is checked against
// what the workload's own discovery emits, byte for byte.
func deploymentAssetPlatformID(t *testing.T, name string) string {
	t.Helper()
	d := &mqlK8sDeployment{}
	d.obj = &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop", UID: "uid-" + types.UID(name)},
	}
	d.Name = plugin.TValue[string]{Data: name, State: plugin.StateIsSet}
	d.Namespace = plugin.TValue[string]{Data: "shop", State: plugin.StateIsSet}
	d.Uid = plugin.TValue[string]{Data: "uid-" + name, State: plugin.StateIsSet}
	d.Kind = plugin.TValue[string]{Data: "Deployment", State: plugin.StateIsSet}
	d.Labels = plugin.TValue[map[string]any]{Data: map[string]any{}, State: plugin.StateIsSet}
	k8s := &mqlK8s{}
	k8s.Deployments = plugin.TValue[[]any]{Data: []any{d}, State: plugin.StateIsSet}

	asset := &inventory.Asset{Name: "cluster", Connections: []*inventory.Config{{Type: "k8s"}}}
	conn := &namespaceDiscoveryConnection{Connection: plugin.NewConnection(1, asset), asset: asset}
	labelFilters, err := labelSelectorFilters(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assets, err := discoverDeployments(conn, &inventory.Config{Options: map[string]string{}}, claimTestClusterID, k8s,
		NewPlatformIdOwnershipIndex(claimTestClusterID), FilterOpts{}, &ResourceFilters{}, labelFilters)
	require.NoError(t, err)
	require.Len(t, assets, 1)
	require.NotEmpty(t, assets[0].PlatformIds)
	return assets[0].PlatformIds[0]
}

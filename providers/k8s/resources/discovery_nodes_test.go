// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

func newTestNode(name, uid string, labels map[string]string) corev1.Node {
	return corev1.Node{
		APIVersion: "v1",
		Kind:       "Node",
		Name:       name,
		UID:        types.UID(uid),
		Labels:     labels,
	}
}

// nodeTestConn is a fake cluster with one namespace and two nodes, one of
// them a control-plane node. options are merged into the connection options.
func nodeTestConn(staged bool, options map[string]string, targets ...string) *namespaceDiscoveryConnection {
	cfg := &inventory.Config{Id: 1, Type: "k8s", Options: map[string]string{}, Discover: &inventory.Discovery{Targets: targets}}
	if staged {
		cfg.Options[plugin.OptionStagedDiscovery] = ""
	}
	for k, v := range options {
		cfg.Options[k] = v
	}
	asset := &inventory.Asset{Name: "K8s Cluster test", Connections: []*inventory.Config{cfg}}
	return &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{newTestNamespace("team-a", "uid-team-a")},
		nodes: []corev1.Node{
			newTestNode("cp-1", "uid-cp-1", map[string]string{"node-role.kubernetes.io/control-plane": ""}),
			newTestNode("worker-1", "uid-worker-1", map[string]string{"pool": "general"}),
		},
	}
}

func nodesOf(inv *inventory.Inventory) []*inventory.Asset {
	var out []*inventory.Asset
	for _, a := range inv.Spec.Assets {
		if a.GetPlatform().GetName() == "k8s-node" {
			out = append(out, a)
		}
	}
	return out
}

func TestDiscoverNodesTarget(t *testing.T) {
	clusterID := shared.NewPlatformId("cluster-uid")
	for _, staged := range []bool{false, true} {
		conn := nodeTestConn(staged, nil, DiscoveryNodes)
		inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
		require.NoError(t, err)

		nodes := nodesOf(inv)
		require.Len(t, nodes, 2, "staged=%v", staged)
		for _, a := range inv.Spec.Assets {
			if a.GetPlatform().GetName() != "k8s-node" {
				// Staged discovery still emits namespaces to reach its namespace
				// stage, but without platform ids they are not scanned.
				assert.Empty(t, a.PlatformIds, "staged=%v: only nodes were asked for, got %s", staged, a.Name)
			}
		}
		got := map[string]*inventory.Asset{}
		for _, n := range nodes {
			got[n.Name] = n
		}
		worker := got["worker-1"]
		require.NotNil(t, worker, "staged=%v", staged)
		assert.Equal(t, []string{clusterID + "/nodes/name/worker-1"}, worker.PlatformIds, "staged=%v", staged)
		assert.Equal(t, "Kubernetes Node", worker.Platform.Title)
		assert.Equal(t, "general", worker.Labels["pool"])
		assert.Equal(t, "worker-1", worker.Labels["k8s.mondoo.com/name"])
		assert.Equal(t, "Node", worker.Labels["k8s.mondoo.com/kind"])
		assert.Equal(t, "uid-worker-1", worker.Labels["k8s.mondoo.com/uid"])
		assert.NotContains(t, worker.Labels, "k8s.mondoo.com/namespace")

		require.Len(t, worker.Connections, 1)
		assert.Empty(t, worker.Connections[0].GetDiscover().GetTargets(), "staged=%v: a node is not discovered again", staged)
		assert.Equal(t, uint32(1), worker.Connections[0].ParentConnectionId, "staged=%v: a node reads through the cluster's connection", staged)
		assert.Empty(t, worker.RelatedAssets, "staged=%v: the cluster is not in the inventory", staged)
	}
}

func TestDiscoverNodesRelatesToCluster(t *testing.T) {
	clusterID := shared.NewPlatformId("cluster-uid")
	for _, staged := range []bool{false, true} {
		conn := nodeTestConn(staged, nil, DiscoveryClusters, DiscoveryNodes)
		inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
		require.NoError(t, err)
		nodes := nodesOf(inv)
		require.Len(t, nodes, 2, "staged=%v", staged)
		for _, n := range nodes {
			assert.Equal(t, []string{clusterID}, relatedPlatformIDs(n), "staged=%v: node %s leads to its cluster", staged, n.Name)
		}
	}
}

func TestDiscoverNodesIsNotPartOfAuto(t *testing.T) {
	for _, staged := range []bool{false, true} {
		inv, err := Discover(newDiscoveryTestRuntime(nodeTestConn(staged, nil, DiscoveryAuto)), mql.Features{})
		require.NoError(t, err)
		assert.Empty(t, nodesOf(inv), "staged=%v", staged)

		inv, err = Discover(newDiscoveryTestRuntime(nodeTestConn(staged, nil, DiscoveryAll)), mql.Features{})
		require.NoError(t, err)
		assert.Len(t, nodesOf(inv), 2, "staged=%v: all includes nodes", staged)
	}
}

func TestDiscoverNodesFilters(t *testing.T) {
	tests := []struct {
		name    string
		options map[string]string
		want    []string
	}{
		{
			name:    "a namespace include list leaves nodes out",
			options: map[string]string{shared.OPTION_NAMESPACE: "team-a"},
		},
		{
			name:    "a namespace label selector leaves nodes out",
			options: map[string]string{shared.OPTION_NAMESPACE_LABEL_SELECTOR: "team=a"},
		},
		{
			name:    "a namespace exclude list keeps nodes",
			options: map[string]string{shared.OPTION_NAMESPACE_EXCLUDE: "kube-system"},
			want:    []string{"cp-1", "worker-1"},
		},
		{
			name:    "an object label selector matches node labels",
			options: map[string]string{shared.OPTION_OBJECT_LABEL_SELECTOR: "pool=general"},
			want:    []string{"worker-1"},
		},
		{
			name:    "a resource filter names one node",
			options: map[string]string{"k8s-resources": "node:cp-1"},
			want:    []string{"cp-1"},
		},
		{
			name:    "a resource filter for another kind leaves nodes out",
			options: map[string]string{"k8s-resources": "pod:team-a:web"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Legacy discovery: the staged path routes a single --namespaces
			// value to its namespace stage, which never looks at nodes.
			conn := nodeTestConn(false, tt.options, DiscoveryNodes)
			inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
			require.NoError(t, err)
			var names []string
			for _, n := range nodesOf(inv) {
				names = append(names, n.Name)
			}
			assert.ElementsMatch(t, tt.want, names)
		})
	}
}

func TestInitK8sNodeResolvesNodeAsset(t *testing.T) {
	conn := nodeTestConn(false, nil, DiscoveryNodes)
	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	var worker *inventory.Asset
	for _, n := range nodesOf(inv) {
		if n.Name == "worker-1" {
			worker = n
		}
	}
	require.NotNil(t, worker)

	// Connect to the node's asset and ask for k8s.node with no args, as a
	// query does (NewResource runs the resource's init).
	nodeConn := nodeTestConn(false, nil)
	nodeConn.asset = worker
	nodeConn.Connection = plugin.NewConnection(2, worker)
	res, err := NewResource(newDiscoveryTestRuntime(nodeConn), "k8s.node", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, "worker-1", res.(*mqlK8sNode).Name.Data)
}

func TestInitK8sNodeWithoutArgsOnOtherAssetIsNotApplicable(t *testing.T) {
	// The cluster's asset names no node.
	_, res, err := initK8sNode(newDiscoveryTestRuntime(nodeTestConn(false, nil)), map[string]*llx.RawData{})
	assert.Nil(t, res)
	assert.True(t, errors.Is(err, llx.ErrNotApplicable), "got %v", err)

	// A namespace's asset names an object, but not a node.
	conn := nodeTestConn(false, nil)
	conn.asset = &inventory.Asset{
		Name:     "team-a",
		Platform: &inventory.Platform{Name: "k8s-namespace"},
		Labels:   map[string]string{"k8s.mondoo.com/name": "team-a"},
	}
	conn.Connection = plugin.NewConnection(2, conn.asset)
	_, res, err = initK8sNode(newDiscoveryTestRuntime(conn), map[string]*llx.RawData{})
	assert.Nil(t, res)
	assert.True(t, errors.Is(err, llx.ErrNotApplicable), "got %v", err)
}

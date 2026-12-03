// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
)

// discoverForClusterRelation runs discovery on a fake cluster with two
// namespaces and returns the inventory.
func discoverForClusterRelation(t *testing.T, staged bool, targets ...string) *inventory.Inventory {
	t.Helper()
	return discoverClusterWithDistro(t, staged, nil, targets...)
}

// discoverClusterWithDistro is discoverForClusterRelation on a cluster whose
// distribution detection returns d.
func discoverClusterWithDistro(t *testing.T, staged bool, d *distro.Result, targets ...string) *inventory.Inventory {
	t.Helper()
	cfg := &inventory.Config{Type: "k8s", Options: map[string]string{}, Discover: &inventory.Discovery{Targets: targets}}
	if staged {
		cfg.Options[plugin.OptionStagedDiscovery] = ""
	}
	asset := &inventory.Asset{Name: "K8s Cluster test", Connections: []*inventory.Config{cfg}}
	conn := &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{newTestNamespace("team-a", "uid-team-a"), newTestNamespace("team-b", "uid-team-b")},
		distro:     d,
	}
	rt := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
	rt.CreateResource = func(runtime *plugin.Runtime, name string, args map[string]*llx.RawData) (plugin.Resource, error) {
		return &mqlK8s{MqlRuntime: runtime}, nil
	}
	inv, err := Discover(rt, mql.Features{})
	require.NoError(t, err)
	return inv
}

// relatedPlatformIDs is every platform id of the assets a is related to.
func relatedPlatformIDs(a *inventory.Asset) []string {
	var out []string
	for _, r := range a.RelatedAssets {
		out = append(out, r.PlatformIds...)
	}
	return out
}

func namespacesOf(inv *inventory.Inventory) []*inventory.Asset {
	var out []*inventory.Asset
	for _, a := range inv.Spec.Assets {
		if a.GetPlatform().GetName() == "k8s-namespace" {
			out = append(out, a)
		}
	}
	return out
}

func TestDiscoverRelatesNamespacesToCluster(t *testing.T) {
	clusterID := shared.NewPlatformId("cluster-uid")
	for _, staged := range []bool{false, true} {
		inv := discoverForClusterRelation(t, staged, DiscoveryAuto)
		var cluster *inventory.Asset
		for _, a := range inv.Spec.Assets {
			if len(a.PlatformIds) == 1 && a.PlatformIds[0] == clusterID {
				cluster = a
			}
		}
		require.NotNil(t, cluster, "staged=%v: the cluster is in the inventory", staged)
		nss := namespacesOf(inv)
		require.Len(t, nss, 2, "staged=%v", staged)
		for _, ns := range nss {
			assert.Contains(t, relatedPlatformIDs(ns), clusterID, "staged=%v: namespace %s leads to its cluster", staged, ns.Name)
		}
		assert.Empty(t, cluster.RelatedAssets, "staged=%v: one edge per namespace, held by the namespace", staged)
	}
}

func TestDiscoverWithoutClusterTargetRelatesNoCluster(t *testing.T) {
	clusterID := shared.NewPlatformId("cluster-uid")
	for _, staged := range []bool{false, true} {
		inv := discoverForClusterRelation(t, staged, DiscoveryNamespaces)
		nss := namespacesOf(inv)
		require.Len(t, nss, 2, "staged=%v", staged)
		for _, ns := range nss {
			assert.NotContains(t, relatedPlatformIDs(ns), clusterID, "staged=%v: the cluster is not in the inventory", staged)
		}
	}
}

func TestRelateNamespacesToClusterWithoutCluster(t *testing.T) {
	ns := &inventory.Asset{Name: "team-a"}
	relateNamespacesToCluster(nil, []*inventory.Asset{ns})
	assert.Empty(t, ns.RelatedAssets)
}

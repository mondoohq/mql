// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

// csiNodesFromManifest loads testdata/csinode.yaml, keyed by CSINode name.
// Synthetic: the fixture describes the mix it holds; no cluster showed it.
func csiNodesFromManifest(t *testing.T) (*mqlK8s, map[string]*mqlK8sCsiNode) {
	t.Helper()
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/csinode.yaml"),
		map[string]string{shared.OPTION_NAMESPACE: ""})
	obj, err := NewResource(runtime, "k8s", map[string]*llx.RawData{})
	require.NoError(t, err)
	root := obj.(*mqlK8s)
	list := root.GetCsiNodes()
	require.NoError(t, list.Error)
	out := map[string]*mqlK8sCsiNode{}
	for _, x := range list.Data {
		n := x.(*mqlK8sCsiNode)
		out[n.Name.Data] = n
	}
	return root, out
}

func TestCsiNodeDrivers(t *testing.T) {
	_, nodes := csiNodesFromManifest(t)
	require.Len(t, nodes, 2)

	a := nodes["node-a"]
	assert.Equal(t, map[string]any{"nfs.csi.example.com": "node-a-nfs"}, a.DriverRegistrations.Data)

	drivers := a.GetDrivers()
	require.NoError(t, drivers.Error)
	require.Len(t, drivers.Data, 2)

	ebs := drivers.Data[0].(*mqlK8sCsiNodeDriver)
	assert.Equal(t, "ebs.csi.aws.com", ebs.Name.Data)
	assert.Equal(t, "i-0123456789abcdef0", ebs.NodeId.Data)
	assert.Equal(t, []any{"topology.ebs.csi.aws.com/zone"}, ebs.TopologyKeys.Data)
	assert.Equal(t, int64(25), ebs.AllocatableVolumes.Data)
	driver := ebs.GetCsiDriver()
	require.NoError(t, driver.Error)
	require.NotNil(t, driver.Data)
	assert.Equal(t, "ebs.csi.aws.com", driver.Data.Name.Data)

	store := drivers.Data[1].(*mqlK8sCsiNodeDriver)
	assert.NotZero(t, store.AllocatableVolumes.State&plugin.StateIsNull, "no volume limit reported")
	assert.Empty(t, store.TopologyKeys.Data)
	noDriver := store.GetCsiDriver()
	require.NoError(t, noDriver.Error)
	assert.Nil(t, noDriver.Data, "no CSIDriver object for the driver")
	assert.NotZero(t, noDriver.State&plugin.StateIsNull)

	assert.Empty(t, nodes["node-gone"].DriverRegistrations.Data)
}

func TestCsiNodeNodeEdges(t *testing.T) {
	root, nodes := csiNodesFromManifest(t)

	node := nodes["node-a"].GetNode()
	require.NoError(t, node.Error)
	require.NotNil(t, node.Data)
	assert.Equal(t, "node-a", node.Data.Name.Data)

	gone := nodes["node-gone"].GetNode()
	require.NoError(t, gone.Error)
	assert.Nil(t, gone.Data)
	assert.NotZero(t, gone.State&plugin.StateIsNull)

	k8sNodes := root.GetNodes()
	require.NoError(t, k8sNodes.Error)
	require.Len(t, k8sNodes.Data, 1)
	back := k8sNodes.Data[0].(*mqlK8sNode).GetCsiNode()
	require.NoError(t, back.Error)
	require.NotNil(t, back.Data)
	assert.Equal(t, "node-a", back.Data.Name.Data)
}

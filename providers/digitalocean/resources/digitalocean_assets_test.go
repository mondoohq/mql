// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKubernetesClusterArgsAddOns(t *testing.T) {
	// Measured: DOKS cluster without GPU nodes, DigitalOcean API, 2026-12-10.
	raw := `{"id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","name":"overview-test-k8s","nfs_csi_plugin":{"enabled":false},"nvidia_gpu_dra_driver":{"enabled":false},"amd_gpu_dra_driver":{"enabled":false},"max_pods_per_node":110,"gpu_operator_ready":false}`
	var c godo.KubernetesCluster
	require.NoError(t, json.Unmarshal([]byte(raw), &c))

	args := kubernetesClusterArgs(&c)
	assert.Equal(t, false, args["nfsCsiPluginEnabled"].Value)
	assert.Equal(t, false, args["nvidiaGpuDraDriverEnabled"].Value)
	assert.Equal(t, false, args["amdGpuDraDriverEnabled"].Value)
	assert.Equal(t, false, args["gpuOperatorReady"].Value)
	assert.Equal(t, int64(110), args["maxPodsPerNode"].Value)

	// Synthetic: a cluster that reports none of the plugin blocks.
	c = godo.KubernetesCluster{}
	require.NoError(t, json.Unmarshal([]byte(`{"id":"k8s-2","name":"bare","gpu_operator_ready":true}`), &c))
	args = kubernetesClusterArgs(&c)
	assert.Nil(t, args["nfsCsiPluginEnabled"].Value)
	assert.Nil(t, args["nvidiaGpuDraDriverEnabled"].Value)
	assert.Nil(t, args["amdGpuDraDriverEnabled"].Value)
	assert.Nil(t, args["maxPodsPerNode"].Value)
	assert.Equal(t, true, args["gpuOperatorReady"].Value)
}

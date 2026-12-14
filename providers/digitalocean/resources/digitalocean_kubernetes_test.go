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

func TestKubernetesMaintenanceArgs(t *testing.T) {
	// Measured: DOKS cluster with the default window, DigitalOcean API, 2026-12-10.
	var mp godo.KubernetesMaintenancePolicy
	require.NoError(t, json.Unmarshal([]byte(`{"start_time":"00:00","duration":"4h0m0s","day":"any"}`), &mp))

	args, err := kubernetesMaintenanceArgs("k8s-1", &mp)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.kubernetes.cluster.maintenanceSchedule/k8s-1", args["__id"].Value)
	assert.Equal(t, "any", args["day"].Value, "the day reads by name, not as the SDK ordinal 0")
	assert.Equal(t, "00:00", args["startTime"].Value)
	assert.Equal(t, "4h0m0s", args["duration"].Value)

	// Synthetic: a named day; no target showed this.
	mp = godo.KubernetesMaintenancePolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{"start_time":"03:00","day":"sunday"}`), &mp))
	args, err = kubernetesMaintenanceArgs("k8s-1", &mp)
	require.NoError(t, err)
	assert.Equal(t, "sunday", args["day"].Value)
	assert.Nil(t, args["duration"].Value)
}

func TestAssociatedIDs(t *testing.T) {
	// Synthetic: nil entries and blank ids are skipped; no target showed these.
	raw := `{"volumes":[{"id":"vol-1","name":"pvc-a"},{"id":"","name":"blank"}],"load_balancers":[{"id":"lb-1","name":"svc"}]}`
	var assoc godo.KubernetesAssociatedResources
	require.NoError(t, json.Unmarshal([]byte(raw), &assoc))
	assoc.Volumes = append(assoc.Volumes, nil)

	assert.Equal(t, []string{"vol-1"}, associatedIDs(assoc.Volumes))
	assert.Equal(t, []string{"lb-1"}, associatedIDs(assoc.LoadBalancers))
	assert.Equal(t, []string{}, associatedIDs(assoc.VolumeSnapshots))
}

func TestKubernetesStatusMessageArgs(t *testing.T) {
	// Synthetic: two messages sharing a timestamp stay distinct; the live
	// cluster reported none.
	raw := `[{"message":"Resource provisioning in progress","timestamp":"2026-12-10T19:00:00Z"},{"message":"Node pool scaled","timestamp":"2026-12-10T19:00:00Z"}]`
	var msgs []*godo.KubernetesClusterStatusMessage
	require.NoError(t, json.Unmarshal([]byte(raw), &msgs))

	a, err := kubernetesStatusMessageArgs("k8s-1", 0, msgs[0])
	require.NoError(t, err)
	b, err := kubernetesStatusMessageArgs("k8s-1", 1, msgs[1])
	require.NoError(t, err)
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	assert.Equal(t, "Resource provisioning in progress", a["message"].Value)
	assertRawTime(t, "2026-12-10T19:00:00Z", a["timestamp"], "timestamp")

	c, err := kubernetesStatusMessageArgs("k8s-1", 2, &godo.KubernetesClusterStatusMessage{Message: "no time"})
	require.NoError(t, err)
	assert.Nil(t, c["timestamp"].Value)
}

func TestKubernetesTaintArgs(t *testing.T) {
	// Synthetic: one key with two effects, and a taint without a value; the
	// live node pool had no taints.
	raw := `[{"key":"gpu","value":"true","effect":"NoSchedule"},{"key":"gpu","effect":"NoExecute"}]`
	var taints []godo.Taint
	require.NoError(t, json.Unmarshal([]byte(raw), &taints))

	a, err := kubernetesTaintArgs("k8s-1", "pool-1", 0, taints[0])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.kubernetes.nodePool.taint/k8s-1/pool-1/0", a["__id"].Value)
	assert.Equal(t, "gpu", a["key"].Value)
	assert.Equal(t, "true", a["value"].Value)
	assert.Equal(t, "NoSchedule", a["effect"].Value)

	b, err := kubernetesTaintArgs("k8s-1", "pool-1", 1, taints[1])
	require.NoError(t, err)
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value, "one key with two effects is two taints")
	assert.Nil(t, b["value"].Value)
	assert.Equal(t, "NoExecute", b["effect"].Value)
}

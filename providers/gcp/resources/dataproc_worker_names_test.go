// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/dataproc/v1"
)

// clusters.list returns worker groups without instanceNames; the lister must
// read them from clusters.get.
func TestDataprocClustersWorkerInstanceNames(t *testing.T) {
	env := setupTestEnv(t, []string{dataproc.CloudPlatformScope})

	// Shapes as returned by the Dataproc API for a two-worker cluster: list
	// carries the master's instance names but not the workers'.
	env.Mux.HandleFunc("/v1/projects/test-project/regions/us-central1/clusters", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"clusters":[{"clusterName":"my-cluster","config":{
			"masterConfig":{"numInstances":1,"instanceNames":["my-cluster-m"]},
			"workerConfig":{"numInstances":2}}}]}`))
	})
	gets := 0
	env.Mux.HandleFunc("/v1/projects/test-project/regions/us-central1/clusters/my-cluster", func(w http.ResponseWriter, r *http.Request) {
		gets++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"clusterName":"my-cluster","config":{
			"masterConfig":{"numInstances":1,"instanceNames":["my-cluster-m"]},
			"workerConfig":{"numInstances":2,"instanceNames":["my-cluster-w-0","my-cluster-w-1"]}}}`))
	})

	res, err := CreateResource(env.Runtime, "gcp.project.dataprocService", map[string]*llx.RawData{
		"projectId": llx.StringData(testProjectId),
	})
	require.NoError(t, err)
	svc := res.(*mqlGcpProjectDataprocService)
	svc.Enabled = plugin.TValue[bool]{Data: true, State: plugin.StateIsSet}
	svc.Regions = plugin.TValue[[]any]{Data: []any{"us-central1"}, State: plugin.StateIsSet}

	clusters, err := svc.clusters()
	require.NoError(t, err)
	require.Len(t, clusters, 1)
	assert.Equal(t, 1, gets)

	cfg := clusters[0].(*mqlGcpProjectDataprocServiceCluster).GetConfig()
	require.NoError(t, cfg.Error)
	worker := cfg.Data.GetWorker()
	require.NoError(t, worker.Error)
	assert.Equal(t, []any{"my-cluster-w-0", "my-cluster-w-1"}, worker.Data.InstanceNames.Data)
}

func TestDataprocClusterMissingInstanceNames(t *testing.T) {
	assert.False(t, dataprocClusterMissingInstanceNames(&dataproc.Cluster{}))
	assert.False(t, dataprocClusterMissingInstanceNames(&dataproc.Cluster{Config: &dataproc.ClusterConfig{
		WorkerConfig: &dataproc.InstanceGroupConfig{NumInstances: 0},
	}}))
	assert.False(t, dataprocClusterMissingInstanceNames(&dataproc.Cluster{Config: &dataproc.ClusterConfig{
		WorkerConfig: &dataproc.InstanceGroupConfig{NumInstances: 1, InstanceNames: []string{"w-0"}},
	}}))
	assert.True(t, dataprocClusterMissingInstanceNames(&dataproc.Cluster{Config: &dataproc.ClusterConfig{
		WorkerConfig: &dataproc.InstanceGroupConfig{NumInstances: 2},
	}}))
	assert.True(t, dataprocClusterMissingInstanceNames(&dataproc.Cluster{Config: &dataproc.ClusterConfig{
		SecondaryWorkerConfig: &dataproc.InstanceGroupConfig{NumInstances: 2},
	}}))
}

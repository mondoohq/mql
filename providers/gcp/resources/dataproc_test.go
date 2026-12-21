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

func TestDetermineDataprocJobType(t *testing.T) {
	t.Run("hadoop job", func(t *testing.T) {
		job := &dataproc.Job{HadoopJob: &dataproc.HadoopJob{}}
		assert.Equal(t, "hadoop", determineDataprocJobType(job))
	})

	t.Run("spark job", func(t *testing.T) {
		job := &dataproc.Job{SparkJob: &dataproc.SparkJob{}}
		assert.Equal(t, "spark", determineDataprocJobType(job))
	})

	t.Run("pyspark job", func(t *testing.T) {
		job := &dataproc.Job{PysparkJob: &dataproc.PySparkJob{}}
		assert.Equal(t, "pyspark", determineDataprocJobType(job))
	})

	t.Run("hive job", func(t *testing.T) {
		job := &dataproc.Job{HiveJob: &dataproc.HiveJob{}}
		assert.Equal(t, "hive", determineDataprocJobType(job))
	})

	t.Run("pig job", func(t *testing.T) {
		job := &dataproc.Job{PigJob: &dataproc.PigJob{}}
		assert.Equal(t, "pig", determineDataprocJobType(job))
	})

	t.Run("sparkR job", func(t *testing.T) {
		job := &dataproc.Job{SparkRJob: &dataproc.SparkRJob{}}
		assert.Equal(t, "sparkR", determineDataprocJobType(job))
	})

	t.Run("sparkSql job", func(t *testing.T) {
		job := &dataproc.Job{SparkSqlJob: &dataproc.SparkSqlJob{}}
		assert.Equal(t, "sparkSql", determineDataprocJobType(job))
	})

	t.Run("presto job", func(t *testing.T) {
		job := &dataproc.Job{PrestoJob: &dataproc.PrestoJob{}}
		assert.Equal(t, "presto", determineDataprocJobType(job))
	})

	t.Run("flink job", func(t *testing.T) {
		job := &dataproc.Job{FlinkJob: &dataproc.FlinkJob{}}
		assert.Equal(t, "flink", determineDataprocJobType(job))
	})

	t.Run("trino job", func(t *testing.T) {
		job := &dataproc.Job{TrinoJob: &dataproc.TrinoJob{}}
		assert.Equal(t, "trino", determineDataprocJobType(job))
	})

	t.Run("unknown job type", func(t *testing.T) {
		job := &dataproc.Job{}
		assert.Equal(t, "unknown", determineDataprocJobType(job))
	})

	t.Run("first match wins when multiple set", func(t *testing.T) {
		job := &dataproc.Job{
			HadoopJob: &dataproc.HadoopJob{},
			SparkJob:  &dataproc.SparkJob{},
		}
		assert.Equal(t, "hadoop", determineDataprocJobType(job))
	})
}

func TestNodePoolTargetToMql(t *testing.T) {
	t.Run("nil NodePoolConfig does not panic", func(t *testing.T) {
		npt := &dataproc.GkeNodePoolTarget{
			NodePool:       "my-pool",
			NodePoolConfig: nil,
			Roles:          []string{"DEFAULT"},
		}
		result := nodePoolTargetToMql(npt)
		assert.Equal(t, "my-pool", result.NodePool)
		assert.Equal(t, []string{"DEFAULT"}, result.Roles)
	})

	t.Run("nil Config and Autoscaling within NodePoolConfig", func(t *testing.T) {
		npt := &dataproc.GkeNodePoolTarget{
			NodePool: "my-pool",
			NodePoolConfig: &dataproc.GkeNodePoolConfig{
				Config:      nil,
				Autoscaling: nil,
				Locations:   []string{"us-central1-a"},
			},
			Roles: []string{"DEFAULT"},
		}
		result := nodePoolTargetToMql(npt)
		assert.Equal(t, "my-pool", result.NodePool)
		assert.Equal(t, []string{"us-central1-a"}, result.NodePoolConfig.Locations)
	})

	t.Run("fully populated does not panic", func(t *testing.T) {
		npt := &dataproc.GkeNodePoolTarget{
			NodePool: "my-pool",
			NodePoolConfig: &dataproc.GkeNodePoolConfig{
				Config: &dataproc.GkeNodeConfig{
					MachineType: "e2-standard-4",
					Accelerators: []*dataproc.GkeNodePoolAcceleratorConfig{
						{AcceleratorCount: 1, AcceleratorType: "nvidia-tesla-t4"},
					},
				},
				Autoscaling: &dataproc.GkeNodePoolAutoscalingConfig{
					MinNodeCount: 1,
					MaxNodeCount: 10,
				},
			},
			Roles: []string{"DEFAULT"},
		}
		result := nodePoolTargetToMql(npt)
		assert.Equal(t, "e2-standard-4", result.NodePoolConfig.Config.MachineType)
		assert.Equal(t, int64(1), result.NodePoolConfig.Autoscaling.MinNodeCount)
		assert.Equal(t, int64(10), result.NodePoolConfig.Autoscaling.MaxNodeCount)
		assert.Len(t, result.NodePoolConfig.Config.Accelerators, 1)
	})
}

func TestDataprocResourceNameFromUri(t *testing.T) {
	cases := map[string]string{
		"https://dataproc.googleapis.com/v1/projects/p/regions/r/autoscalingPolicies/ap": "projects/p/regions/r/autoscalingPolicies/ap",
		"projects/p/regions/r/autoscalingPolicies/ap":                                    "projects/p/regions/r/autoscalingPolicies/ap",
		"just-a-name": "just-a-name",
		"":            "",
	}
	for in, want := range cases {
		assert.Equal(t, want, dataprocResourceNameFromUri(in), "dataprocResourceNameFromUri(%q)", in)
	}
}

func TestDataprocEffectiveSshEnabled(t *testing.T) {
	tests := []struct {
		name         string
		ic           *dataproc.IdentityConfig
		imageVersion string
		want         bool
		wantKnown    bool
	}{
		// Measured: single-node clusters created 2026-11-15; the API returned no
		// securityConfig for the 2.2 cluster and identityConfig {enableSsh: false}
		// for the 2.3 one created with enableSsh false.
		{"2.2 image, no setting: enabled by default", nil, "2.2.89-debian12", true, true},
		{"2.3 image, explicit false", &dataproc.IdentityConfig{}, "2.3.38-debian12", false, true},
		// Synthetic: the documented defaults and the remaining shapes; no target showed these.
		{"3.1 image, no setting: disabled by default", nil, "3.1.2-debian12", false, true},
		{"3.0 image, no setting: enabled by default", nil, "3.0-debian12", true, true},
		{"explicit true on a 3.1 image", &dataproc.IdentityConfig{EnableSsh: true}, "3.1.0", true, true},
		{"user mapping without enableSsh falls back to the image default",
			&dataproc.IdentityConfig{UserServiceAccountMapping: map[string]string{"a@example.com": "sa@example.com"}}, "2.2.10-debian12", true, true},
		{"unparseable image version is unknown", nil, "", false, false},
		{"custom image without a numeric version is unknown", nil, "custom", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, known := dataprocEffectiveSshEnabled(tt.ic, tt.imageVersion)
			assert.Equal(t, tt.wantKnown, known)
			if known {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestDataprocZoneRef(t *testing.T) {
	tests := []struct {
		uri, def, project, zone string
	}{
		// Measured: a live single-node cluster created with zone us-central1-a,
		// 2026-11-23 (project replaced); Dataproc reported the full URL.
		{"https://www.googleapis.com/compute/v1/projects/p1/zones/us-central1-a", "p0", "p1", "us-central1-a"},
		// Synthetic: the other two forms Dataproc accepts for zoneUri.
		{"projects/p1/zones/us-central1-f", "p0", "p1", "us-central1-f"},
		{"us-central1-f", "p0", "p0", "us-central1-f"},
		// Synthetic: Auto Zone Placement leaves it empty; malformed values.
		{"", "p0", "", ""},
		{"us-central1-f", "", "", ""},
		{"projects/p1/regions/us-central1", "p0", "", ""},
	}
	for _, tt := range tests {
		p, z := dataprocZoneRef(tt.uri, tt.def)
		assert.Equal(t, tt.project, p, tt.uri)
		assert.Equal(t, tt.zone, z, tt.uri)
	}
}

// clusters.list returns worker groups without instanceNames; the lister must
// read them from clusters.get.
func TestDataprocClustersWorkerInstanceNames(t *testing.T) {
	env := setupTestEnv(t, []string{dataproc.CloudPlatformScope})

	// Synthetic: list and get responses trimmed to the instance groups, in
	// the shape the issue reported for a live two-worker cluster (list has
	// the master's instance names but not the workers', get has both). No
	// cluster could be created to measure them.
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

// Synthetic: each combination of worker groups, counts and names; no target
// showed these.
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

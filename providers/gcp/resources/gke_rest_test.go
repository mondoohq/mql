// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	containerrest "google.golang.org/api/container/v1"
)

// Synthetic: field names from the container/v1 REST Cluster of
// google.golang.org/api v0.319.0; no GKE cluster was available to read.
const gkeRestClustersBody = `{"clusters":[
 {"id":"c1","name":"prod","networkConfig":{"networkSuite":"NETWORK_SUITE_ENTERPRISE","granularNatConfig":{"enabled":true}},
  "addonsConfig":{"wizSensorConfig":{"enabled":true,"imageTag":"1.0.12603","effectiveImageTag":"1.0.13000","systemCriticalPriorityEnabled":true,"apiKeySecretUri":"projects/p/secrets/wiz/versions/1"}}},
 {"id":"c2","name":"dev","networkConfig":{}},
 {"name":"no-id"}
]}`

func decodeGkeRestClusters(t *testing.T) map[string]*containerrest.Cluster {
	var resp containerrest.ListClustersResponse
	require.NoError(t, json.Unmarshal([]byte(gkeRestClustersBody), &resp))
	return gkeRestClustersById(resp.Clusters)
}

func TestGkeRestClustersById(t *testing.T) {
	byId := decodeGkeRestClusters(t)
	assert.Len(t, byId, 2)
	assert.Equal(t, "prod", byId["c1"].Name)
	assert.Equal(t, "dev", byId["c2"].Name)
	assert.Empty(t, gkeRestClustersById([]*containerrest.Cluster{nil}))
}

func TestGkeNetworkSuiteAndGranularNat(t *testing.T) {
	byId := decodeGkeRestClusters(t)
	assert.Equal(t, "NETWORK_SUITE_ENTERPRISE", byId["c1"].NetworkConfig.NetworkSuite)
	assert.True(t, gkeGranularNatEnabled(byId["c1"].NetworkConfig))
	// Synthetic: GKE omits the granular NAT message at its default.
	assert.False(t, gkeGranularNatEnabled(byId["c2"].NetworkConfig))
	assert.False(t, gkeGranularNatEnabled(nil))
}

func TestGkeNetworkSuiteOf(t *testing.T) {
	byId := decodeGkeRestClusters(t)
	suite := gkeNetworkSuiteOf(byId["c1"])
	if assert.NotNil(t, suite) {
		assert.Equal(t, "NETWORK_SUITE_ENTERPRISE", *suite)
	}
	// Synthetic: a network config without a suite reads as empty, not null.
	suite = gkeNetworkSuiteOf(byId["c2"])
	if assert.NotNil(t, suite) {
		assert.Equal(t, "", *suite)
	}
	// Synthetic: a cluster with no network config, and a missing cluster,
	// read as null.
	assert.Nil(t, gkeNetworkSuiteOf(&containerrest.Cluster{Id: "c3"}))
	assert.Nil(t, gkeNetworkSuiteOf(nil))
}

func TestGkeWizSensorArgs(t *testing.T) {
	byId := decodeGkeRestClusters(t)
	args := gkeWizSensorArgs("ac1", byId["c1"].AddonsConfig.WizSensorConfig)
	assert.Equal(t, "ac1/wizSensorConfig", args["__id"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "1.0.12603", args["imageTag"].Value)
	assert.Equal(t, "1.0.13000", args["effectiveImageTag"].Value)
	assert.Equal(t, true, args["systemCriticalPriorityEnabled"].Value)
	assert.NotContains(t, args, "apiKeySecretUri")

	// Synthetic: no Wiz Sensor message means the addon is off.
	args = gkeWizSensorArgs("ac2", nil)
	assert.Equal(t, false, args["enabled"].Value)
	assert.Equal(t, "", args["imageTag"].Value)
	assert.Equal(t, false, args["systemCriticalPriorityEnabled"].Value)
}

func TestGkeRestClustersNilSafe(t *testing.T) {
	// Synthetic: a sub-resource built without the shared lister (a cluster
	// resolved outside the cluster list) reads nothing rather than panicking.
	var r *gkeRestClusters
	c, err := r.cluster("c1")
	assert.NoError(t, err)
	assert.Nil(t, c)
	c, err = (&gkeRestClusters{}).cluster("c1")
	assert.NoError(t, err)
	assert.Nil(t, c)
}

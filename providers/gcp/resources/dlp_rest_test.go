// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	dlprest "google.golang.org/api/dlp/v2"
)

func TestDlpRestTableProfileDecode(t *testing.T) {
	// Synthetic: field names from GooglePrivacyDlpV2TableDataProfile of
	// google.golang.org/api v0.319.0; no AlloyDB profile was available to read.
	body := `{"name":"projects/p1/locations/global/tableDataProfiles/t1","cluster":"projects/p1/locations/us-central1/clusters/orders","databaseId":"orders","schemaId":"public","dataStorageLocations":["us-central1","us-east1"]}`
	var p dlprest.GooglePrivacyDlpV2TableDataProfile
	require.NoError(t, json.Unmarshal([]byte(body), &p))
	assert.Equal(t, "orders", p.DatabaseId)
	assert.Equal(t, "public", p.SchemaId)
	assert.Equal(t, []string{"us-central1", "us-east1"}, p.DataStorageLocations)
	assert.Equal(t, "projects/p1/locations/us-central1/clusters/orders", p.Cluster)
}

func TestDlpProfileClusterMatches(t *testing.T) {
	cluster := "projects/p1/locations/us-central1/clusters/orders"
	// Synthetic: a full cluster name, with and without the service prefix.
	assert.True(t, dlpProfileClusterMatches(cluster, "", cluster, "p1"))
	assert.True(t, dlpProfileClusterMatches("//alloydb.googleapis.com/"+cluster, "", cluster, "p1"))
	assert.False(t, dlpProfileClusterMatches("projects/p1/locations/us-east1/clusters/orders", "", cluster, "p1"))
	// Synthetic: a bare cluster ID, located by the profiled resource.
	assert.True(t, dlpProfileClusterMatches("orders", "//alloydb.googleapis.com/projects/p1/locations/us-central1/clusters/orders/instances/i1", cluster, "p1"))
	assert.False(t, dlpProfileClusterMatches("orders", "//alloydb.googleapis.com/projects/p1/locations/us-east1/clusters/orders/instances/i1", cluster, "p1"))
	// Synthetic: a bare ID with no location to go by matches by ID in the project.
	assert.True(t, dlpProfileClusterMatches("orders", "", cluster, "p1"))
	assert.False(t, dlpProfileClusterMatches("orders", "", cluster, "p2"))
	assert.False(t, dlpProfileClusterMatches("billing", "", cluster, "p1"))
}

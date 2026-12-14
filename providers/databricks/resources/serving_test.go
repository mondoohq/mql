// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/serving"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: an endpoint detail shaped after the serving API's
// ServedEntityOutput struct tags; no endpoint was read for this change.
func TestServedEntityReplicas(t *testing.T) {
	var detail serving.ServingEndpointDetailed
	require.NoError(t, json.Unmarshal([]byte(`{
		"name": "gpu-endpoint",
		"config": {
			"served_entities": [
				{"name": "scales-to-zero", "min_replicas": 0, "max_replicas": 4},
				{"name": "pinned", "min_replicas": 2, "max_replicas": 2},
				{"name": "workload-sized", "workload_size": "Small"}
			]
		}
	}`), &detail))

	minR, maxR := servedEntityReplicas(&detail, "scales-to-zero")
	require.NotNil(t, minR, "an explicit 0 minimum is scale-to-zero, not unset")
	assert.Equal(t, int64(0), *minR)
	require.NotNil(t, maxR)
	assert.Equal(t, int64(4), *maxR)

	minR, maxR = servedEntityReplicas(&detail, "pinned")
	require.NotNil(t, minR)
	require.NotNil(t, maxR)
	assert.Equal(t, int64(2), *minR)
	assert.Equal(t, int64(2), *maxR)

	minR, maxR = servedEntityReplicas(&detail, "workload-sized")
	assert.Nil(t, minR)
	assert.Nil(t, maxR)

	minR, maxR = servedEntityReplicas(&detail, "not-there")
	assert.Nil(t, minR)
	assert.Nil(t, maxR)

	minR, maxR = servedEntityReplicas(nil, "pinned")
	assert.Nil(t, minR)
	assert.Nil(t, maxR)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bqv2 "google.golang.org/api/bigquery/v2"
)

func TestBigqueryRoutineConnection(t *testing.T) {
	// Synthetic: a remote function and a Spark procedure, shaped after the
	// routines.get REST reference; no live routine was read.
	var remote bqv2.Routine
	require.NoError(t, json.Unmarshal([]byte(`{
	  "routineType": "SCALAR_FUNCTION",
	  "securityMode": "INVOKER",
	  "remoteFunctionOptions": {"endpoint": "https://fn-abc.a.run.app", "connection": "projects/p/locations/us/connections/remote", "maxBatchingRows": "10"}
	}`), &remote))
	assert.Equal(t, "projects/p/locations/us/connections/remote", bigqueryRoutineConnection(&remote))
	assert.Equal(t, int64(10), remote.RemoteFunctionOptions.MaxBatchingRows)
	assert.Equal(t, "INVOKER", remote.SecurityMode)

	spark := &bqv2.Routine{SparkOptions: &bqv2.SparkOptions{Connection: "p.us.spark"}}
	assert.Equal(t, "p.us.spark", bigqueryRoutineConnection(spark))

	assert.Equal(t, "", bigqueryRoutineConnection(&bqv2.Routine{}))
	assert.Equal(t, "", bigqueryRoutineConnection(nil))
}

func TestBigqueryEnumValue(t *testing.T) {
	assert.Equal(t, "", bigqueryEnumValue("SECURITY_MODE_UNSPECIFIED"))
	assert.Equal(t, "DEFINER", bigqueryEnumValue("DEFINER"))
	assert.Equal(t, "", bigqueryEnumValue(""))
}

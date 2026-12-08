// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	bqv2 "google.golang.org/api/bigquery/v2"
)

// Synthetic: a remote model over a Vertex AI endpoint and a trained model with
// one Vertex AI registration, shaped after the models.get REST reference. No
// live model was read for these cases.
const remoteModelJSON = `{
  "modelReference": {"projectId": "p1", "datasetId": "d1", "modelId": "m1"},
  "modelType": "",
  "creationTime": "1733650000000",
  "location": "US",
  "remoteModelInfo": {
    "endpoint": "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/endpoints/1234567890",
    "connection": "projects/p1/locations/us/connections/vertex-conn",
    "maxBatchingRows": "50"
  },
  "encryptionConfiguration": {"kmsKeyName": "projects/p1/locations/us/keyRings/r/cryptoKeys/k"}
}`

const trainedModelJSON = `{
  "modelReference": {"projectId": "p1", "datasetId": "d1", "modelId": "churn"},
  "modelType": "BOOSTED_TREE_CLASSIFIER",
  "featureColumns": [{"name": "tenure"}, {"name": "plan"}, {}],
  "labelColumns": [{"name": "predicted_churned"}],
  "transformColumns": [{"name": "tenure_scaled", "type": {"typeKind": "FLOAT64"}, "transformSql": "ML.STANDARD_SCALER(tenure) OVER()"}],
  "trainingRuns": [
    {"startTime": "2026-11-01T10:00:00Z"},
    {"startTime": "2026-12-01T10:00:00.5Z", "vertexAiModelId": "churn", "trainingOptions": {"modelRegistry": "VERTEX_AI"}}
  ],
  "defaultTrialId": "3",
  "optimalTrialIds": ["3"]
}`

func decodeModel(t *testing.T, s string) *bqv2.Model {
	t.Helper()
	var m bqv2.Model
	require.NoError(t, json.Unmarshal([]byte(s), &m))
	return &m
}

func TestBigqueryModelDecode(t *testing.T) {
	// Synthetic: the REST tags carry int64 values as JSON strings; a mistyped
	// tag would decode them as zero.
	m := decodeModel(t, remoteModelJSON)
	require.NotNil(t, m.RemoteModelInfo)
	assert.Equal(t, int64(50), m.RemoteModelInfo.MaxBatchingRows)
	assert.Equal(t, "projects/p1/locations/us/connections/vertex-conn", m.RemoteModelInfo.Connection)
	assert.Equal(t, "projects/p1/locations/us-central1/endpoints/1234567890", vertexaiEndpointNameFromURL(m.RemoteModelInfo.Endpoint))

	tm := decodeModel(t, trainedModelJSON)
	assert.Equal(t, []any{"tenure", "plan"}, bigqueryStandardSqlFieldNames(tm.FeatureColumns))
	assert.Equal(t, []any{map[string]any{
		"name": "tenure_scaled", "type": "FLOAT64", "transformSql": "ML.STANDARD_SCALER(tenure) OVER()",
	}}, bigqueryTransformColumns(tm.TransformColumns))
	assert.Equal(t, int64(3), tm.DefaultTrialId)

	last := lastBigqueryTrainingRun(tm.TrainingRuns)
	require.NotNil(t, last)
	assert.Equal(t, "churn", last.VertexAiModelId)
	got := bigqueryTrainingRunTime(last)
	assert.Equal(t, time.Date(2026, 12, 1, 10, 0, 0, 500000000, time.UTC), *(got.Value.(*time.Time)))
}

func TestLastBigqueryTrainingRun(t *testing.T) {
	// Synthetic: nil entries and an empty list.
	assert.Nil(t, lastBigqueryTrainingRun(nil))
	first := &bqv2.TrainingRun{StartTime: "a"}
	assert.Same(t, first, lastBigqueryTrainingRun([]*bqv2.TrainingRun{first, nil}))
}

func TestBigqueryTrainingRunTime(t *testing.T) {
	// Synthetic: no run is null, a run with only the millisecond field falls
	// back to it, and an unparsable startTime falls back too.
	assert.Equal(t, llx.NilData, bigqueryTrainingRunTime(nil))
	got := bigqueryTrainingRunTime(&bqv2.TrainingRun{TrainingStartTime: 1733650000000})
	assert.Equal(t, time.UnixMilli(1733650000000).UTC(), *(got.Value.(*time.Time)))
	got = bigqueryTrainingRunTime(&bqv2.TrainingRun{StartTime: "garbage", TrainingStartTime: 1000})
	assert.Equal(t, time.UnixMilli(1000).UTC(), *(got.Value.(*time.Time)))
	assert.Equal(t, llx.NilData, bigqueryTrainingRunTime(&bqv2.TrainingRun{}))
}

func TestBigqueryMillisTime(t *testing.T) {
	// Synthetic: an omitted timestamp is null, not the Unix epoch.
	assert.Equal(t, llx.NilData, bigqueryMillisTime(0))
	got := bigqueryMillisTime(1733650000000)
	assert.Equal(t, time.UnixMilli(1733650000000).UTC(), *(got.Value.(*time.Time)))
}

func TestBigqueryVertexAiModelName(t *testing.T) {
	// Synthetic: multi-region and regional datasets, and the empty cases.
	assert.Equal(t, "projects/p1/locations/us-central1/models/churn", bigqueryVertexAiModelName("p1", "US", "churn"))
	assert.Equal(t, "projects/p1/locations/europe-west4/models/churn", bigqueryVertexAiModelName("p1", "eu", "churn"))
	assert.Equal(t, "projects/p1/locations/asia-northeast1/models/churn", bigqueryVertexAiModelName("p1", "asia-northeast1", "churn"))
	assert.Equal(t, "projects/x/locations/y/models/z", bigqueryVertexAiModelName("p1", "US", "projects/x/locations/y/models/z"))
	assert.Equal(t, "", bigqueryVertexAiModelName("p1", "US", ""))
	assert.Equal(t, "", bigqueryVertexAiModelName("p1", "", "churn"))
	assert.Equal(t, "", bigqueryVertexAiModelName("", "US", "churn"))
}

func TestVertexaiEndpointNameFromURL(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		// Synthetic: endpoint URL with a method suffix.
		{"https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/endpoints/42:predict", "projects/p/locations/us-central1/endpoints/42"},
		// Synthetic: bare resource name.
		{"projects/p/locations/europe-west4/endpoints/7", "projects/p/locations/europe-west4/endpoints/7"},
		// Synthetic: foundation models are publisher models, not endpoints.
		{"https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.0-flash", ""},
		{"gemini-2.0-flash", ""},
		{"", ""},
		{"projects/p/locations/us/endpoints/", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, vertexaiEndpointNameFromURL(tt.in), tt.in)
	}
}

func TestBigqueryConnectionProject(t *testing.T) {
	// Synthetic: both spellings of a connection reference.
	assert.Equal(t, "p1", bigqueryConnectionProject("projects/p1/locations/us/connections/c"))
	assert.Equal(t, "p1", bigqueryConnectionProject("p1.us.c"))
	assert.Equal(t, "", bigqueryConnectionProject("c"))
}

func TestIsAllDigits(t *testing.T) {
	assert.True(t, isAllDigits("629145041219"))
	assert.False(t, isAllDigits("my-project-1"))
	assert.False(t, isAllDigits(""))
}

func TestProjectRefMatches(t *testing.T) {
	// Synthetic: references read from API data name a project by ID or number.
	assert.True(t, projectRefMatches("p1", "p1", ""))
	assert.True(t, projectRefMatches("123", "p1", "123"))
	assert.False(t, projectRefMatches("p2", "p1", "123"))
	assert.False(t, projectRefMatches("456", "p1", "123"))
	// Synthetic: an unknown project number never matches a numeric reference.
	assert.False(t, projectRefMatches("123", "p1", ""))
	assert.False(t, projectRefMatches("", "p1", "123"))
	assert.False(t, projectRefMatches("p1", "", ""))
}

func TestInScannedProjectWithoutLookup(t *testing.T) {
	// Synthetic: a named project ID is decided without a project lookup, so a
	// nil runtime is never touched.
	ok, err := inScannedProject(nil, "p1", "p1")
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = inScannedProject(nil, "p1", "other-project")
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = inScannedProject(nil, "", "123")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestVertexaiRefInProjectRejectsBadRegion(t *testing.T) {
	// Synthetic: the region is placed in an endpoint host, so a location that
	// is not a region shape is refused before any lookup.
	for _, name := range []string{
		"",
		"projects/p1/locations/evil.example.com#/endpoints/1",
		"projects/p1/locations/us/endpoints/1",
		"projects/p1/locations/global/models/m",
		"projects/p1/locations//endpoints/1",
	} {
		ok, err := vertexaiRefInProject(nil, "p1", name)
		require.NoError(t, err, name)
		assert.False(t, ok, name)
	}
	ok, err := vertexaiRefInProject(nil, "p1", "projects/p1/locations/us-central1/endpoints/1")
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = vertexaiRefInProject(nil, "p1", "projects/p2/locations/us-central1/endpoints/1")
	require.NoError(t, err)
	assert.False(t, ok)
}

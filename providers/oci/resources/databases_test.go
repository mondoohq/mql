// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/opensearch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpensearchServiceLogging(t *testing.T) {
	// Synthetic: a cluster that reports no logging config.
	enabled, retention := opensearchServiceLogging(nil)
	assert.False(t, enabled)
	assert.Nil(t, retention)

	// Synthetic: a logging config with no sinks is not logging.
	enabled, retention = opensearchServiceLogging(&opensearch.LoggingConfig{})
	assert.False(t, enabled)
	assert.Nil(t, retention)

	// Synthetic: several sinks report the shortest retention.
	enabled, retention = opensearchServiceLogging(&opensearch.LoggingConfig{
		OpenSearchLoggingConfig: []opensearch.OpenSearchLoggingConfig{
			{LogRetentionDays: new(90)},
			{LogRetentionDays: new(14)},
			{LogRetentionDays: nil},
		},
	})
	assert.True(t, enabled)
	require.NotNil(t, retention)
	assert.Equal(t, 14, *retention)

	// Synthetic: a sink without a retention value is still logging, with
	// retention unknown.
	enabled, retention = opensearchServiceLogging(&opensearch.LoggingConfig{
		OpenSearchLoggingConfig: []opensearch.OpenSearchLoggingConfig{{}},
	})
	assert.True(t, enabled)
	assert.Nil(t, retention)
}

// Synthetic: the JSON shape the OpenSearch API documents for loggingConfig on
// a cluster summary decodes into what the helper reads.
func TestOpensearchServiceLoggingDecode(t *testing.T) {
	var summary opensearch.OpensearchClusterSummary
	require.NoError(t, json.Unmarshal([]byte(`{
		"loggingConfig": {"openSearchLoggingConfig": [{"logRetentionDays": 30}]}
	}`), &summary))

	enabled, retention := opensearchServiceLogging(summary.LoggingConfig)
	assert.True(t, enabled)
	require.NotNil(t, retention)
	assert.Equal(t, 30, *retention)
}

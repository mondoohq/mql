// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeLogStream(t *testing.T) {
	// Synthetic: a Datadog stream. The SDK decodes it into the HTTP variant of
	// its union, whose typed sink has no Datadog keys; the decoded sink must
	// still carry them.
	var datadog []*management.LogStreamResponseSchema
	require.NoError(t, json.Unmarshal([]byte(`[{
		"id": "lst_1",
		"name": "datadog",
		"type": "datadog",
		"status": "active",
		"sink": {"datadogRegion": "us", "datadogApiKey": "[REDACTED]"},
		"filters": [{"type": "category", "name": "auth.login.fail"}]
	}]`), &datadog))
	require.Len(t, datadog, 1)
	got, err := decodeLogStream(datadog[0])
	require.NoError(t, err)
	require.NotNil(t, got.ID)
	require.NotNil(t, got.Type)
	require.NotNil(t, got.Status)
	assert.Equal(t, "lst_1", *got.ID)
	assert.Equal(t, "datadog", *got.Type)
	assert.Equal(t, "active", *got.Status)
	assert.Equal(t, map[string]any{"datadogRegion": "us", "datadogApiKey": "[REDACTED]"}, got.Sink)
	assert.Equal(t, []map[string]any{{"type": "category", "name": "auth.login.fail"}}, got.Filters)

	// Synthetic: an HTTP stream keeps its own sink keys.
	var httpStream management.LogStreamResponseSchema
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "lst_2",
		"name": "siem",
		"type": "http",
		"status": "suspended",
		"sink": {"httpEndpoint": "https://siem.example.com", "httpContentFormat": "JSONLINES"}
	}`), &httpStream))
	got, err = decodeLogStream(&httpStream)
	require.NoError(t, err)
	assert.Equal(t, "suspended", *got.Status)
	assert.Equal(t, "https://siem.example.com", got.Sink["httpEndpoint"])
	assert.Equal(t, "JSONLINES", got.Sink["httpContentFormat"])
	assert.Nil(t, got.Filters)

	// Synthetic: an empty union carries no stream.
	_, err = decodeLogStream(&management.LogStreamResponseSchema{})
	assert.Error(t, err)
}

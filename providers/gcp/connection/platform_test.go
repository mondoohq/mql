// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResourceTechnologyUrlAIObjects(t *testing.T) {
	tests := []struct {
		service, region, objectType string
	}{
		{"vertexai", "us-central1", "notebookruntime"},
		{"vertexai", "us-central1", "reasoningengine"},
		{"vertexai", "us-central1", "indexendpoint"},
		{"workbench", "us-central1-a", "instance"},
		{"discoveryengine", "global", "datastore"},
		{"discoveryengine", "global", "engine"},
		{"discoveryengine", "global", "dataconnector"},
	}
	for _, tt := range tests {
		t.Run(tt.service+"/"+tt.objectType, func(t *testing.T) {
			assert.Equal(t,
				[]string{"gcp", "my-project", tt.service, tt.region, tt.objectType},
				ResourceTechnologyUrl(tt.service, "my-project", tt.region, tt.objectType, "id"))
		})
	}

	// an unknown object type of a known service falls back to "other"
	assert.Equal(t, []string{"gcp", "my-project", "discoveryengine", "global", "other"},
		ResourceTechnologyUrl("discoveryengine", "my-project", "global", "schema", "id"))
}

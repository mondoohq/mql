// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/atlas-sdk/v20250312029/admin"
)

func TestClusterTLSSettings(t *testing.T) {
	tests := []struct {
		name     string
		payload  string
		wantMin  *string
		wantMode *string
	}{
		{
			// Synthetic: a dedicated cluster description carrying both settings,
			// shaped as the Atlas Admin API documents advancedConfiguration.
			name:     "both settings reported",
			payload:  `{"name":"c1","advancedConfiguration":{"minimumEnabledTlsProtocol":"TLS1_2","tlsCipherConfigMode":"DEFAULT"}}`,
			wantMin:  new("TLS1_2"),
			wantMode: new("DEFAULT"),
		},
		{
			// Synthetic: no advancedConfiguration block; no target showed this.
			name:    "no advancedConfiguration",
			payload: `{"name":"c1"}`,
		},
		{
			// Synthetic: an advancedConfiguration block that names only the
			// minimum protocol; no target showed this.
			name:    "cipher mode omitted",
			payload: `{"name":"c1","advancedConfiguration":{"minimumEnabledTlsProtocol":"TLS1_3"}}`,
			wantMin: new("TLS1_3"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c admin.ClusterDescription20240805
			require.NoError(t, json.Unmarshal([]byte(tt.payload), &c))
			gotMin, gotMode := clusterTLSSettings(c)
			assert.Equal(t, tt.wantMin, gotMin, "an unreported setting is nil, never \"\"")
			assert.Equal(t, tt.wantMode, gotMode, "an unreported setting is nil, never \"\"")
		})
	}
}

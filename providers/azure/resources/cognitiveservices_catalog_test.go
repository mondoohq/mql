// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/cognitiveservices/armcognitiveservices/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestParseModelDate(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	tests := []struct {
		name  string
		value *string
		want  string // RFC3339, or "" when the result must be nil
	}{
		{"date only", strPtr("2025-06-30"), "2025-06-30T00:00:00Z"},
		{"rfc3339", strPtr("2025-06-30T12:30:00Z"), "2025-06-30T12:30:00Z"},
		{"nil", nil, ""},
		{"empty", strPtr(""), ""},
		// An unparseable value must yield nil rather than a zero time: a zero time
		// would read as a retirement date in 1970 and make every deployment look
		// long expired.
		{"unparseable", strPtr("not-a-date"), ""},
		{"partial", strPtr("2025-06"), ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseModelDate(tt.value)
			if tt.want == "" {
				if got != nil {
					t.Errorf("parseModelDate(%v) = %v, want nil", tt.value, got)
				}
				return
			}
			if got == nil {
				t.Fatalf("parseModelDate(%v) = nil, want %s", *tt.value, tt.want)
			}
			if formatted := got.UTC().Format(time.RFC3339); formatted != tt.want {
				t.Errorf("parseModelDate(%v) = %s, want %s", *tt.value, formatted, tt.want)
			}
		})
	}
}

func TestManagedComputeCapacityToMql(t *testing.T) {
	// Synthetic: one record ID reported for two data zones; no target showed this.
	runtime := azureTestRuntime()
	capacity := func(scope string, available int32) *mqlAzureSubscriptionCognitiveServicesServiceManagedComputeCapacity {
		res, err := managedComputeCapacityToMql(runtime, &armcognitiveservices.ManagedComputeCapacity{
			ID: new("same"),
			Properties: &armcognitiveservices.ManagedComputeCapacityProperties{
				AcceleratorType: new("Azure.H100"), OfferScope: new("DataZone"), ScopeID: &scope, AvailableAccelerators: &available,
			},
		})
		require.NoError(t, err)
		return res.(*mqlAzureSubscriptionCognitiveServicesServiceManagedComputeCapacity)
	}
	us, eu := capacity("US", 8), capacity("EU", 0)
	assert.Equal(t, int64(8), us.AvailableAccelerators.Data)
	assert.Equal(t, int64(0), eu.AvailableAccelerators.Data)
	assert.False(t, eu.AvailableAccelerators.IsNull())
	assert.Equal(t, "EU", eu.ScopeId.Data)
}

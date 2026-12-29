// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fake server answers only the exact $filter in its routes, so a filter
// that is not escaped gets a 404.
func TestFetchDevicesByDisplayName(t *testing.T) {
	// Synthetic: device names with and without a single quote; no target
	// showed these.
	tests := []struct {
		name        string
		displayName string
		wantFilter  string
	}{
		{"plain name", "LAPTOP-01", "displayName eq 'LAPTOP-01'"},
		{"single quote in the name", "O'Brien's Mac", "displayName eq 'O''Brien''s Mac'"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := newPimGroupGraph(t, map[string]fakeRoute{
				tc.wantFilter: {status: 200, body: `{"value": [{"id": "device-1"}]}`},
			})
			resp, err := fetchDevicesByDisplayName(context.Background(), g.client(), tc.displayName)
			require.NoError(t, err)
			require.Len(t, resp.GetValue(), 1)
			assert.Equal(t, "device-1", *resp.GetValue()[0].GetId())
		})
	}
}

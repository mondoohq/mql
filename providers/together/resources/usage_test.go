// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUsageLineItems(t *testing.T) {
	// Synthetic: shaped like the documented billing usage report; values invented.
	r := newRoutedTogether(t, map[string]string{
		"/v1/billing/usage": `{
		  "object": "list", "billing_period": "2026-12", "currency": "USD", "organization_id": "org-1",
		  "next_cursor": null,
		  "data": [
		    {"date": "2026-12-01", "start_time": "2026-12-01T00:00:00Z", "end_time": "2026-12-02T00:00:00Z",
		     "line_items": [
		       {"product_name": "Serverless Inference - Input Tokens", "cost": "1.25", "quantity": "1420000",
		        "unit_price": "0.00000088", "pricing_dimensions": {"model": "example-org/Example-8B"},
		        "attributes": {"endpoint_id": "endpoint-1"}},
		       {"product_name": "Serverless Inference - Input Tokens", "cost": "0", "quantity": "0",
		        "unit_price": "not-a-number", "pricing_dimensions": {}, "attributes": {}}
		     ]},
		    {"date": "2026-12-02", "start_time": "2026-12-02T00:00:00Z", "end_time": "2026-12-03T00:00:00Z",
		     "line_items": [
		       {"product_name": "Dedicated Endpoint - GPU Hours", "cost": "48.00", "quantity": "12",
		        "unit_price": "4.00", "pricing_dimensions": {"hardware": "1x_nvidia_h100_80gb_sxm"}, "attributes": {}}
		     ]}
		  ]
		}`,
	})

	items, err := r.usage()
	require.NoError(t, err)
	require.Len(t, items, 3, "one entry per line item across all windows")

	first := items[0].(*mqlTogetherUsageLineItem)
	assert.Equal(t, "2026-12-01", first.Date.Data)
	assert.Equal(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), *first.StartTime.Data)
	assert.Equal(t, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), *first.EndTime.Data)
	assert.Equal(t, "Serverless Inference - Input Tokens", first.ProductName.Data)
	assert.Equal(t, 1.25, first.Cost.Data)
	assert.Equal(t, 1420000.0, first.Quantity.Data)
	assert.Equal(t, 0.00000088, first.UnitPrice.Data)
	assert.Equal(t, map[string]any{"model": "example-org/Example-8B"}, first.PricingDimensions.Data)

	second := items[1].(*mqlTogetherUsageLineItem)
	assert.Equal(t, 0.0, second.Cost.Data, "a zero cost is a measured zero")
	assertNull(t, second.UnitPrice, "unreadable unitPrice")
	assert.NotSame(t, first, second, "two items of one product in one window stay apart")

	third := items[2].(*mqlTogetherUsageLineItem)
	assert.Equal(t, "Dedicated Endpoint - GPU Hours", third.ProductName.Data)
	assert.Equal(t, 48.0, third.Cost.Data)
}

func TestParseDecimal(t *testing.T) {
	// Synthetic: decimal strings the billing API documents, and malformed values.
	for in, want := range map[string]float64{"1.25": 1.25, "0": 0, " 48.00 ": 48, "0.00000088": 0.00000088} {
		got := parseDecimal(in)
		require.NotNil(t, got, in)
		assert.Equal(t, want, *got, in)
	}
	for _, bad := range []string{"", "  ", "USD 1", "NaN", "Inf"} {
		assert.Nil(t, parseDecimal(bad), "%q is not an amount", bad)
	}
}

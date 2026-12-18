// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	together "github.com/togethercomputer/together-go"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// usage reports the organization's billed usage for the current month at
// daily granularity. Line item attributes are left out: they carry resource
// identifiers whose set varies by product and is not documented, so there is
// no way to tell what a given product puts there.
func (r *mqlTogether) usage() ([]any, error) {
	client := togetherConn(r.MqlRuntime).Client()

	windows, err := collectPages(client.Organization.Usage.Costs.List(context.Background(), together.OrganizationUsageCostListParams{
		Granularity: together.OrganizationUsageCostListParamsGranularityDay,
	}))
	if err != nil {
		return nil, classifyRefusal(err)
	}

	res := []any{}
	for _, w := range windows {
		for i, item := range w.LineItems {
			obj, err := CreateResource(r.MqlRuntime, "together.usageLineItem", usageLineItemArgs(w, item, i))
			if err != nil {
				return nil, err
			}
			res = append(res, obj)
		}
	}
	return res, nil
}

// usageLineItemArgs maps one line item of a billing window onto
// together.usageLineItem. Line items carry no identifier of their own, and the
// same product appears once per pricing dimension and attribution in a window,
// so the item is keyed by its window and its position in it.
func usageLineItemArgs(w together.BillingUsageWindow, item together.BillingUsageLineItem, index int) map[string]*llx.RawData {
	dims := make(map[string]any, len(item.PricingDimensions))
	for k, v := range item.PricingDimensions {
		dims[k] = v
	}
	window := w.Date
	if !w.StartTime.IsZero() {
		window = w.StartTime.UTC().Format(time.RFC3339)
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData("usage/" + window + "/" + strconv.Itoa(index)),
		"date":              llx.StringData(w.Date),
		"startTime":         llx.TimeDataPtr(timeOrNil(w.StartTime)),
		"endTime":           llx.TimeDataPtr(timeOrNil(w.EndTime)),
		"productName":       llx.StringData(item.ProductName),
		"cost":              llx.FloatDataPtr(parseDecimal(item.Cost)),
		"quantity":          llx.FloatDataPtr(parseDecimal(item.Quantity)),
		"unitPrice":         llx.FloatDataPtr(parseDecimal(item.UnitPrice)),
		"pricingDimensions": llx.MapData(dims, types.String),
	}
}

// parseDecimal reads a decimal string the billing API uses for amounts. An
// empty, unreadable or non-finite value is nil, not zero: zero is a real cost.
func parseDecimal(s string) *float64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return nil
	}
	return &f
}

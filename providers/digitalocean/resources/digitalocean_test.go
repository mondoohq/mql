// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestFormatDoTime(t *testing.T) {
	// Regression: dict timestamps must render the zero time as "" rather
	// than a misleading "0001-01-01T00:00:00Z" when the API omits them.
	cases := []struct {
		name string
		in   time.Time
		want string
	}{
		{"zero value", time.Time{}, ""},
		{"unset pointer deref", time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC), ""},
		{"real timestamp", time.Date(2026, time.June, 19, 18, 30, 0, 0, time.UTC), "2026-06-19T18:30:00Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, formatDoTime(tc.in))
		})
	}
}

// assertRawTime checks that a time field holds the given RFC 3339 instant.
func assertRawTime(t *testing.T, want string, got *llx.RawData, what string) {
	t.Helper()
	w, err := time.Parse(time.RFC3339, want)
	require.NoError(t, err)
	ts, ok := got.Value.(*time.Time)
	require.True(t, ok, "%s: want a time, got %#v", what, got.Value)
	assert.True(t, w.Equal(*ts), "%s: want %s, got %s", what, w, ts)
}

func TestOrNullHelpers(t *testing.T) {
	// Synthetic: the zero value of each type is what the API sends for an
	// unset member; no target showed a member that is set to zero on purpose.
	assert.Nil(t, stringOrNull("").Value)
	assert.Equal(t, "x", stringOrNull("x").Value)
	assert.Nil(t, intOrNull(0).Value)
	assert.Equal(t, int64(7), intOrNull(7).Value)
	assert.Nil(t, timeOrNull(time.Time{}).Value)
	assertRawTime(t, "2026-12-01T08:57:38Z", timeOrNull(time.Date(2026, 12, 1, 8, 57, 38, 0, time.UTC)), "timeOrNull")
}

// Synthetic: resource limits in the shape of godo v1.260 ResourceLimit JSON, where limit arrives as a number or a string; no live account was checked.
func TestAccountResourceLimitArgs(t *testing.T) {
	var l godo.ResourceLimit
	require.NoError(t, json.Unmarshal([]byte(`{"product":"kubernetes","resource":"clusters","limit":"10","unit":"count"}`), &l))
	args, err := accountResourceLimitArgs(&l)
	require.NoError(t, err)
	assert.Equal(t, "kubernetes", args["product"].Value)
	assert.Equal(t, "clusters", args["resource"].Value)
	assert.Equal(t, int64(10), args["limit"].Value)
	assert.Equal(t, "count", args["unit"].Value)

	other, err := accountResourceLimitArgs(&godo.ResourceLimit{Product: "kubernetes", Resource: "node_pools"})
	require.NoError(t, err)
	assert.NotEqual(t, args["__id"].Value, other["__id"].Value)
	assert.Nil(t, other["unit"].Value)

	// Synthetic: a limit beyond the int64 range is capped, not wrapped negative.
	huge, err := accountResourceLimitArgs(&godo.ResourceLimit{Product: "spaces", Resource: "bytes", Limit: math.MaxUint64})
	require.NoError(t, err)
	assert.Equal(t, int64(math.MaxInt64), huge["limit"].Value)
}

// Synthetic: the resource limits endpoint is paginated and a refusal is an error; no live account was checked.
func TestAccountResourceLimits(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/account/resource_limits": {200, `{"resource_limits":[
			{"product":"droplets","resource":"droplets","limit":25,"unit":"count"},
			{"product":"kubernetes","resource":"clusters","limit":"10","unit":"count"}
		],"links":{},"meta":{"total":2}}`},
	})
	acct := &mqlDigitaloceanAccount{MqlRuntime: rt}
	out, err := acct.resourceLimits()
	require.NoError(t, err)
	require.Len(t, out, 2)
	k := out[1].(*mqlDigitaloceanAccountResourceLimit)
	assert.Equal(t, "clusters", k.Resource.Data)
	assert.Equal(t, int64(10), k.Limit.Data)

	rt = statusRuntime(t, map[string]route{
		"/v2/account/resource_limits": {403, `{"id":"forbidden","message":"denied"}`},
	})
	_, err = (&mqlDigitaloceanAccount{MqlRuntime: rt}).resourceLimits()
	require.Error(t, err)
}

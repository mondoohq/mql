// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompareTime(t *testing.T) {
	// Synthetic: ordering of the Never sentinels against real times, which
	// time.Before and time.After get wrong for NeverFutureTime.
	now := time.Now() // carries a monotonic reading, like time.now in MQL
	past := time.Unix(1700000000, 0)
	sameSecond := time.Unix(1700000000, 500)

	tests := []struct {
		name string
		l, r time.Time
		want int
	}{
		{"never future after now", NeverFutureTime, now, 1},
		{"now before never future", now, NeverFutureTime, -1},
		{"never past before now", NeverPastTime, now, -1},
		{"now after never past", now, NeverPastTime, 1},
		{"never future after never past", NeverFutureTime, NeverPastTime, 1},
		{"never past before never future", NeverPastTime, NeverFutureTime, -1},
		{"never future equals itself", NeverFutureTime, NeverFutureTime, 0},
		{"now after past", now, past, 1},
		{"past before now", past, now, -1},
		{"nanoseconds break a tie", past, sameSecond, -1},
		{"equal times", past, time.Unix(1700000000, 0), 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, compareTime(&tc.l, &tc.r))
		})
	}

	t.Run("never survives the primitive round trip", func(t *testing.T) {
		for _, never := range []*Primitive{NeverFuturePrimitive, NeverPastPrimitive} {
			raw := never.RawData()
			got, ok := raw.Value.(*time.Time)
			require.True(t, ok)
			require.NotNil(t, got)
			if never == NeverFuturePrimitive {
				assert.True(t, got.Equal(NeverFutureTime))
				assert.Equal(t, 1, compareTime(got, &now))
			} else {
				assert.True(t, got.Equal(NeverPastTime))
				assert.Equal(t, -1, compareTime(got, &now))
			}
		}
	})
}

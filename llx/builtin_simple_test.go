// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"strings"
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

// Synthetic: text with more elements than the limit is an error, and the most
// that is allowed is not.
func TestTextElementLimit(t *testing.T) {
	call := func(f func(*blockExecutor, *RawData, *Chunk, uint64) (*RawData, uint64, error), text string, args ...*Primitive) *RawData {
		t.Helper()
		res, _, err := f(&blockExecutor{}, StringData(text), &Chunk{Function: &Function{Args: args}}, 0)
		require.NoError(t, err)
		return res
	}
	tooMany := strings.Repeat("\n", maxTextElements)

	res := call(stringLinesV2, tooMany)
	require.ErrorContains(t, res.Error, "cannot call 'lines'")
	assert.Nil(t, res.Value)
	res = call(stringLinesV2, tooMany[1:])
	require.NoError(t, res.Error)
	assert.Len(t, res.Value, maxTextElements)

	res = call(stringSplitV2, tooMany, StringPrimitive("\n"))
	require.ErrorContains(t, res.Error, "cannot call 'split'")
	res = call(stringFindV2, tooMany+"\n", StringPrimitive("\\s"))
	require.ErrorContains(t, res.Error, "cannot call 'find'")
	res = call(stringJsonV2, "["+strings.Repeat("0,", maxTextElements)+"0]")
	require.ErrorContains(t, res.Error, "cannot call 'json'")
}

// Synthetic: only what separates values counts, not what is inside a string.
func TestJsonExceeds(t *testing.T) {
	tests := []struct {
		doc   string
		count int
	}{
		{`[1, 2, 3]`, 3},
		{`{"a": 1, "b": [{}]}`, 4},
		{`["a,b", "[{,", "\",[", "\\", 1]`, 5},
	}
	for _, tc := range tests {
		t.Run(tc.doc, func(t *testing.T) {
			assert.False(t, jsonExceeds(tc.doc, tc.count))
			assert.True(t, jsonExceeds(tc.doc, tc.count-1))
		})
	}
}

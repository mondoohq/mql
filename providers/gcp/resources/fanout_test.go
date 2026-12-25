// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: every case here covers the helper's contract, not API data.

func TestFanOutKeepsItemOrder(t *testing.T) {
	// The first items finish last, so completion order is not item order.
	items := []int{0, 1, 2, 3, 4}
	got, err := fanOutAll(items, func(i int) ([]string, error) {
		time.Sleep(time.Duration(len(items)-i) * 5 * time.Millisecond)
		return []string{string(rune('a' + i)), string(rune('A' + i))}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "A", "b", "B", "c", "C", "d", "D", "e", "E"}, got)
}

func TestFanOutRunsInParallelWithinTheLimit(t *testing.T) {
	var running, peak atomic.Int32
	fanOut(make([]struct{}, 3*locationFanOutLimit), func(struct{}) ([]any, error) {
		n := running.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		running.Add(-1)
		return nil, nil
	})
	assert.Greater(t, peak.Load(), int32(1))
	assert.LessOrEqual(t, peak.Load(), int32(locationFanOutLimit))
}

func TestFanOutCallsEveryItemWhenOneFails(t *testing.T) {
	boom := errors.New("boom")
	res := fanOut([]int{0, 1, 2}, func(i int) ([]int, error) {
		if i == 1 {
			return []int{i}, boom
		}
		return []int{i}, nil
	})
	require.Len(t, res, 3)
	assert.Equal(t, []int{0}, res[0].items)
	assert.Equal(t, []int{1}, res[1].items)
	assert.Equal(t, boom, res[1].err)
	assert.Equal(t, []int{2}, res[2].items)
	assert.NoError(t, res[2].err)
}

func TestFanOutAllReturnsTheFirstErrorInItemOrder(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	_, err := fanOutAll([]int{0, 1, 2}, func(i int) ([]int, error) {
		switch i {
		case 1:
			time.Sleep(20 * time.Millisecond)
			return nil, first
		case 2:
			return nil, second
		}
		return []int{i}, nil
	})
	assert.Equal(t, first, err)
}

// A panic has to reach the goroutine that serves the request, the only one the
// plugin recovers in.
func TestFanOutPanicsInTheCaller(t *testing.T) {
	assert.PanicsWithValue(t, "nil pointer", func() {
		fanOut([]int{0, 1, 2}, func(i int) ([]any, error) {
			if i == 1 {
				panic("nil pointer")
			}
			return nil, nil
		})
	})
}

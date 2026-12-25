// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package syncx

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPanics(t *testing.T) {
	var panics Panics
	var wg sync.WaitGroup
	var finished atomic.Int32
	for i := range 5 {
		wg.Go(func() {
			panics.Catch(func() {
				if i == 2 {
					panic("nil pointer")
				}
				finished.Add(1)
			})
		})
	}
	wg.Wait()
	assert.Equal(t, int32(4), finished.Load(), "the other tasks finish")
	assert.PanicsWithValue(t, "nil pointer", panics.Rethrow)
}

func TestPanicsWithoutAPanic(t *testing.T) {
	var panics Panics
	panics.Catch(func() {})
	assert.NotPanics(t, panics.Rethrow)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a successful fetch runs once; a failed fetch is not kept, so the
// next caller fetches again.
func TestMemoKeepsResultsButNotErrors(t *testing.T) {
	c := &FlyioConnection{}
	calls := 0
	ok := func() (int, error) { calls++; return 7, nil }
	v, err := Memoized(c, "ok", ok)
	require.NoError(t, err)
	assert.Equal(t, 7, v)
	v, err = Memoized(c, "ok", ok)
	require.NoError(t, err)
	assert.Equal(t, 7, v)
	assert.Equal(t, 1, calls)

	attempts := 0
	flaky := func() (int, error) {
		attempts++
		if attempts == 1 {
			return 0, errors.New("503")
		}
		return 9, nil
	}
	_, err = Memoized(c, "flaky", flaky)
	assert.Error(t, err)
	v, err = Memoized(c, "flaky", flaky)
	require.NoError(t, err)
	assert.Equal(t, 9, v)
	assert.Equal(t, 2, attempts)
}

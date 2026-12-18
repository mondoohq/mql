// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the index is built once and a failed build is retried.
func TestCachedIndex(t *testing.T) {
	k := &mqlK8s{}
	builds := 0
	build := func() (map[string][]any, error) {
		builds++
		return map[string][]any{"a": {1}}, nil
	}

	failed, err := cachedIndex(k, "x", func() (map[string][]any, error) { return nil, errors.New("denied") })
	require.Error(t, err)
	assert.Nil(t, failed)

	first, err := cachedIndex(k, "x", build)
	require.NoError(t, err)
	second, err := cachedIndex(k, "x", build)
	require.NoError(t, err)
	assert.Equal(t, 1, builds)
	assert.Equal(t, first, second)

	other, err := cachedIndex(k, "y", func() (map[string][]any, error) { return map[string][]any{"b": {2}}, nil })
	require.NoError(t, err)
	assert.Equal(t, map[string][]any{"b": {2}}, other)
}

// Synthetic: grouping keeps list order, skips other types and repeated keys.
func TestGroupBy(t *testing.T) {
	items := []any{"a1", 7, "b1", "a2", "ab"}
	idx := groupBy(items, func(s string) []string {
		keys := []string{}
		for _, r := range s {
			if r >= 'a' && r <= 'z' {
				keys = append(keys, string(r), string(r))
			}
		}
		return keys
	})
	assert.Equal(t, map[string][]any{
		"a": {"a1", "a2", "ab"},
		"b": {"b1", "ab"},
	}, idx)
}

// Synthetic: a lookup never hands out the index's own slice.
func TestIndexLookup(t *testing.T) {
	idx := map[string][]any{"a": {1, 2}}
	got := indexLookup(idx, "a")
	got[0] = 9
	assert.Equal(t, []any{1, 2}, idx["a"])
	assert.Equal(t, []any{}, indexLookup(idx, "missing"))
}

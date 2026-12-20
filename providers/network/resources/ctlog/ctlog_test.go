// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ctlog

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLimitEntries(t *testing.T) {
	// Synthetic: newest first by notBefore, unknown dates last, ID breaks ties.
	entries := []Entry{
		{ID: 1, NotBefore: ts("2025-01-01T00:00:00Z")},
		{ID: 2},
		{ID: 3, NotBefore: ts("2026-01-01T00:00:00Z")},
		{ID: 4, NotBefore: ts("2025-01-01T00:00:00Z")},
	}
	got, truncated := limitEntries(entries, 3)
	assert.True(t, truncated)
	ids := []int64{}
	for _, e := range got {
		ids = append(ids, e.ID)
	}
	assert.Equal(t, []int64{3, 4, 1}, ids)

	_, truncated = limitEntries([]Entry{{ID: 1}}, 3)
	assert.False(t, truncated)
}

func TestNormalizeDomain(t *testing.T) {
	d, err := NormalizeDomain(" WWW.Example.COM. ")
	require.NoError(t, err)
	assert.Equal(t, "www.example.com", d)
	for _, bad := range []string{"", "192.0.2.1", "::1", "%.example.com", "example.com&exclude=x", "a b.com"} {
		_, err := NormalizeDomain(bad)
		assert.Error(t, err, bad)
	}
}

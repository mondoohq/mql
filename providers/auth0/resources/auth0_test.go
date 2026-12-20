// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/auth0/go-auth0/v3/management/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeCursorPages builds a chain of checkpoint-paginated pages from the given
// result batches and cursors. cursors[i] is the cursor page i hands out; an
// empty cursor marks the last page, as the SDK does.
func fakeCursorPages(batches [][]string, cursors []string, calls *int) *core.Page[*string, string, struct{}] {
	var build func(i int) *core.Page[*string, string, struct{}]
	build = func(i int) *core.Page[*string, string, struct{}] {
		next := cursors[i]
		return &core.Page[*string, string, struct{}]{
			Results: batches[i],
			RawResponse: core.PageResponse[*string, string, struct{}]{
				Results: batches[i],
				Next:    &next,
				Done:    next == "",
			},
			NextPageFunc: func(context.Context) (*core.Page[*string, string, struct{}], error) {
				*calls++
				if i+1 >= len(batches) {
					return nil, core.ErrNoPages
				}
				return build(i + 1), nil
			},
		}
	}
	return build(0)
}

func TestCollectPages(t *testing.T) {
	ctx := context.Background()

	// Synthetic: three checkpoint pages, the last one with no cursor.
	calls := 0
	first := fakeCursorPages([][]string{{"a", "b"}, {"c"}, {"d"}}, []string{"c1", "c2", ""}, &calls)
	got, err := collectPages(ctx, first, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c", "d"}, got)
	assert.Equal(t, 2, calls)

	// Synthetic: a server that hands back the same cursor twice stops the walk
	// instead of looping.
	calls = 0
	stuck := fakeCursorPages([][]string{{"a"}, {"b"}, {"c"}, {"d"}}, []string{"same", "same", "same", ""}, &calls)
	got, err = collectPages(ctx, stuck, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, got)
	assert.Equal(t, 1, calls)

	// Synthetic: an offset listing ends with an empty page, which the SDK
	// reports as ErrNoPages.
	calls = 0
	offset := fakeCursorPages([][]string{{"a"}, {"b"}}, []string{"p1", "p2"}, &calls)
	got, err = collectPages(ctx, offset, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, got)

	// Synthetic: a failure on a later page fails the whole listing rather than
	// returning a truncated one.
	boom := errors.New("boom")
	failing := &core.Page[*string, string, struct{}]{
		Results:     []string{"a"},
		RawResponse: core.PageResponse[*string, string, struct{}]{Results: []string{"a"}, Next: new(string("c1"))},
		NextPageFunc: func(context.Context) (*core.Page[*string, string, struct{}], error) {
			return nil, boom
		},
	}
	_, err = collectPages(ctx, failing, nil)
	assert.ErrorIs(t, err, boom)

	// Synthetic: the first request failed.
	_, err = collectPages[*string, string, struct{}](ctx, nil, boom)
	assert.ErrorIs(t, err, boom)
}

func TestCursorKey(t *testing.T) {
	a, b := "x", "x"
	one, two := 1, 2
	assert.Equal(t, cursorKey(&a), cursorKey(&b))
	assert.NotEqual(t, cursorKey(&one), cursorKey(&two))
	assert.NotEqual(t, cursorKey(new(string("1"))), cursorKey(&one))
}

func TestEnumHelpers(t *testing.T) {
	type enum string
	v := enum("rotating")
	assert.Equal(t, "rotating", *enumPtr(&v))
	assert.Nil(t, enumPtr[enum](nil))
	assert.Equal(t, "rotating", *enumVal(v))
	// Synthetic: the SDK decodes an absent non-pointer enum as "".
	assert.Nil(t, enumVal(enum("")))
	assert.Equal(t, []any{"a", "b"}, strList([]enum{"a", "b"}))
	assert.Equal(t, []any{}, strList[string](nil))
}

func TestNonZeroTime(t *testing.T) {
	assert.Nil(t, nonZeroTime(time.Time{}))
	ts := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	require.NotNil(t, nonZeroTime(ts))
	assert.Equal(t, ts, *nonZeroTime(ts))
}

func TestMapStrings(t *testing.T) {
	// Synthetic: decoded JSON lists, a non-list value and an absent key.
	m := map[string]any{
		"algs":  []any{"RS256", 7.0, "PS256"},
		"empty": []any{},
		"str":   "RS256",
	}
	assert.Equal(t, []any{"RS256", "PS256"}, mapStrings(m, "algs"))
	assert.Equal(t, []any{}, mapStrings(m, "empty"))
	assert.Nil(t, mapStrings(m, "str"))
	assert.Nil(t, mapStrings(m, "missing"))
	assert.Nil(t, mapStrings(nil, "algs"))

	assert.True(t, stringListData(nil).Value == nil)
	assert.Equal(t, []any{"RS256"}, stringListData([]any{"RS256"}).Value)
}

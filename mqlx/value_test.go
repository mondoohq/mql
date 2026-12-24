// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlx

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

func TestValuePath(t *testing.T) {
	var top *valuePath
	tests := []struct {
		path *valuePath
		want string
	}{
		{top, ""},
		{top.key("users"), "users"},
		{top.index(3), "[3]"},
		{top.key("users").index(3).key("name"), "users[3].name"},
		{top.index(0).index(12), "[0][12]"},
		{top.key("a").key(strings.Repeat("k", maxPathKeyLen+1)).key("b"), "a." + strings.Repeat("k", maxPathKeyLen) + "....b"},
	}
	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.path.String())
		})
	}

	deep := top
	for i := range maxPathLen {
		deep = deep.index(i)
	}
	got := deep.String()
	assert.LessOrEqual(t, len(got), maxPathLen+len("..."))
	assert.True(t, strings.HasPrefix(got, "...["), got[:10])
	assert.True(t, strings.HasSuffix(got, "["+strconv.Itoa(maxPathLen-1)+"]"))
}

// allocated is how many bytes f allocates.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// Synthetic: a long key does not cost its length again for everything below it.
func TestNormalizeLongKey(t *testing.T) {
	const keyLen, count = 1 << 20, 1000
	key := strings.Repeat("k", keyLen)
	list := make([]any, count)
	for i := range list {
		list[i] = "text"
	}
	nested := any("text")
	for range count {
		nested = map[string]any{"a": nested}
	}
	n := &normalizer{}
	for name, data := range map[string]any{"list": list, "nested": nested} {
		t.Run(name, func(t *testing.T) {
			var got any
			bytes := allocated(func() {
				got = n.value(&llx.RawData{Type: types.Dict, Value: map[string]any{key: data}}, nil)
			})
			assert.Equal(t, map[string]any{key: data}, got)
			assert.Less(t, bytes, uint64(10*keyLen))
		})
	}

	t.Run("decode errors", func(t *testing.T) {
		var dst map[string][]int
		var err error
		bytes := allocated(func() { err = decode(map[string]any{key: list}, &dst) })
		require.ErrorContains(t, err, "k...[999]: cannot decode string into int")
		assert.Less(t, bytes, uint64(10*keyLen))
	})
}

func TestNormalizeErrorPaths(t *testing.T) {
	failed := errors.New("no access")
	block := func(data *llx.RawData) map[string]any { return map[string]any{"name": data} }
	n := &normalizer{}
	got := n.value(&llx.RawData{Type: types.Array(types.Block), Value: []any{
		block(llx.StringData("root")),
		block(&llx.RawData{Type: types.String, Error: failed}),
	}}, (*valuePath)(nil).key("users"))
	assert.Equal(t, []any{map[string]any{"name": "root"}, map[string]any{"name": nil}}, got)
	assert.Equal(t, []FieldError{{Path: "users[1].name", Err: failed}}, n.errs)
}

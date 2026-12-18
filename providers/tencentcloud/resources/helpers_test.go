// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
)

func strPtr(s string) *string { return &s }

func TestParseTencentTime(t *testing.T) {
	cases := []struct {
		name string
		in   *string
		want *time.Time
	}{
		// Synthetic: CAM CreateTime shape from the SubAccountInfo data type
		// (https://www.tencentcloud.com/document/api/598/32230).
		{"no offset is China Standard Time", strPtr("2023-05-04 10:00:00"), ptrTime(time.Date(2023, 5, 4, 2, 0, 0, 0, time.UTC))},
		{"RFC 3339 keeps its offset", strPtr("2023-05-04T10:00:00Z"), ptrTime(time.Date(2023, 5, 4, 10, 0, 0, 0, time.UTC))},
		{"bare date", strPtr("2024-06-01"), ptrTime(time.Date(2024, 5, 31, 16, 0, 0, 0, time.UTC))},
		// Synthetic: absent and placeholder values; no target showed these.
		{"nil", nil, nil},
		{"empty", strPtr(""), nil},
		{"zero placeholder", strPtr("0000-00-00 00:00:00"), nil},
		{"garbage", strPtr("yesterday"), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, parseTencentTime(c.in))
		})
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestEpochAuto(t *testing.T) {
	// Synthetic: epoch values in seconds, in milliseconds, zero and nil; no target showed this.
	sec := uint64(1717200000)
	ms := uint64(1717200000123)
	zero := uint64(0)
	assert.Equal(t, time.Unix(1717200000, 0).UTC(), *epochAuto(&sec))
	assert.Equal(t, time.UnixMilli(1717200000123).UTC(), *epochAuto(&ms))
	assert.Nil(t, epochAuto(&zero), "zero means never, not 1970")
	assert.Nil(t, epochAuto(nil))
}

// pager serves numbered items in pages of size, reporting total.
func pager(items, total int) func(page, size uint64) ([]int, uint64, error) {
	return func(page, size uint64) ([]int, uint64, error) {
		start := int((page - 1) * size)
		res := []int{}
		for i := start; i < start+int(size) && i < items; i++ {
			res = append(res, i)
		}
		return res, uint64(total), nil
	}
}

func intKey(i int) string { return strconv.Itoa(i) }

func TestPageAll(t *testing.T) {
	// Synthetic: a page-numbered listing over three pages; no target showed this.
	got, err := pageAll(2, intKey, pager(5, 5))
	require.NoError(t, err)
	assert.Equal(t, []int{0, 1, 2, 3, 4}, got)

	got, err = pageAll(2, intKey, pager(0, 0))
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestPageAllServiceCapsPageSize(t *testing.T) {
	// Synthetic: asked for 200, the service returns 20 per page. Ending on the
	// short first page would silently drop the rest.
	capped := func(page, size uint64) ([]int, uint64, error) {
		return pager(45, 45)(page, 20)
	}
	got, err := pageAll(200, intKey, capped)
	require.NoError(t, err)
	assert.Len(t, got, 45)
}

func TestPageAllWithoutTotalEndsOnShortPage(t *testing.T) {
	// Synthetic: a listing that reports no total; no target showed this.
	got, err := pageAll(2, intKey, pager(3, 0))
	require.NoError(t, err)
	assert.Equal(t, []int{0, 1, 2}, got)
}

func TestPageAllStuckCursor(t *testing.T) {
	// Synthetic: a service that ignores the page number; no target showed this.
	calls := 0
	stuck := func(page, size uint64) ([]int, uint64, error) {
		calls++
		return []int{0, 1}, 100, nil
	}
	_, err := pageAll(2, intKey, stuck)
	require.Error(t, err)
	assert.Equal(t, 2, calls)
}

func TestPageAllError(t *testing.T) {
	// Synthetic: a page that fails; no target showed this.
	boom := errors.New("boom")
	_, err := pageAll(2, intKey, func(page, size uint64) ([]int, uint64, error) {
		if page == 2 {
			return nil, 0, boom
		}
		return []int{0, 1}, 4, nil
	})
	assert.ErrorIs(t, err, boom, "a failed page fails the listing instead of returning a short list")
}

type fakeListed struct {
	id   string
	name string
	num  int64
}

func (f *fakeListed) MqlID() string   { return f.id }
func (f *fakeListed) MqlName() string { return "fake" }

func TestSelectFromList(t *testing.T) {
	// Synthetic: a listing of two resources; no target showed this.
	items := []any{
		&fakeListed{id: "a", name: "alpha", num: 1},
		&fakeListed{id: "b", name: "beta", num: 2},
	}
	list := func() ([]any, error) { return items, nil }
	sels := []selector[*fakeListed]{
		{arg: "name", value: func(f *fakeListed) any { return f.name }},
		{arg: "num", value: func(f *fakeListed) any { return f.num }},
	}

	_, res, err := selectFromList("fake", map[string]*llx.RawData{"name": llx.StringData("beta")}, list, sels...)
	require.NoError(t, err)
	assert.Equal(t, "b", res.MqlID())

	_, res, err = selectFromList("fake", map[string]*llx.RawData{"num": llx.IntData(1)}, list, sels...)
	require.NoError(t, err)
	assert.Equal(t, "a", res.MqlID())

	// Every given selector must match.
	_, _, err = selectFromList("fake", map[string]*llx.RawData{"name": llx.StringData("beta"), "num": llx.IntData(1)}, list, sels...)
	assert.EqualError(t, err, `fake with name "beta" and num 1 not found`)

	_, res, err = selectFromList("fake", map[string]*llx.RawData{"name": llx.StringData("gamma")}, list, sels...)
	assert.EqualError(t, err, `fake with name "gamma" not found`)
	assert.Nil(t, res)

	_, _, err = selectFromList("fake", map[string]*llx.RawData{}, list, sels...)
	assert.EqualError(t, err, "fake requires name or num")

	_, _, err = selectFromList("fake", map[string]*llx.RawData{"other": llx.StringData("x")}, list, sels...)
	assert.EqualError(t, err, "fake cannot be selected by other, use name or num")
}

func TestSelectFromListPassesListErrorAndCompleteArgs(t *testing.T) {
	// Synthetic: a refused listing and arguments complete enough to build the resource; no target showed this.
	sels := []selector[*fakeListed]{{arg: "name", value: func(f *fakeListed) any { return f.name }}}
	refused := errors.New("refused")
	_, _, err := selectFromList("fake", map[string]*llx.RawData{"name": llx.StringData("a")},
		func() ([]any, error) { return nil, refused }, sels...)
	assert.ErrorIs(t, err, refused)

	full := map[string]*llx.RawData{"__id": llx.StringData("x"), "name": llx.StringData("a"), "num": llx.IntData(1)}
	args, res, err := selectFromList("fake", full, func() ([]any, error) { t.Fatal("listed"); return nil, nil }, sels...)
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.Equal(t, full, args)
}

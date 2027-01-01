// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tcerr "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func sdkErr(code string) error { return tcerr.NewTencentCloudSDKError(code, "msg", "req") }

func TestForRegionsKeepsPartialResults(t *testing.T) {
	// Synthetic: three regions answering differently; no target showed this mix.
	answers := map[string]error{
		"ap-guangzhou": nil,
		"ap-singapore": sdkErr("UnauthorizedOperation"),
		"ap-mumbai":    sdkErr("UnsupportedRegion"),
	}
	got, err := forRegions([]string{"ap-guangzhou", "ap-singapore", "ap-mumbai"}, "cvm:DescribeInstances",
		func(region string) ([]string, error) {
			if e := answers[region]; e != nil {
				return nil, e
			}
			return []string{region + "/ins-1", region + "/ins-2"}, nil
		})
	require.NoError(t, err, "one readable region is a partial answer, not a failure")
	assert.Equal(t, []string{"ap-guangzhou/ins-1", "ap-guangzhou/ins-2"}, got)
}

func TestForRegionsAllUnreadableFails(t *testing.T) {
	// Synthetic: every region refuses the listing; no target showed this.
	got, err := forRegions([]string{"ap-guangzhou", "ap-singapore"}, "cvm:DescribeInstances",
		func(region string) ([]string, error) { return nil, sdkErr("UnauthorizedOperation") })
	require.Error(t, err, "no region answered, so an empty list would be an all-clear nobody measured")
	assert.Nil(t, got)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	var e *llx.Error
	require.True(t, errors.As(err, &e))
	assert.Equal(t, []string{"cvm:DescribeInstances"}, e.Permissions)
}

func TestForRegionsFailedRegionFailsList(t *testing.T) {
	// Synthetic: one region answers, another is throttled or fails; no target showed this.
	for code, kind := range map[string]llx.ErrorKind{
		"RequestLimitExceeded":        llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS,
		"InternalError":               llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
		"AuthFailure.SignatureExpire": llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
	} {
		got, err := forRegions([]string{"ap-guangzhou", "ap-tokyo"}, "cvm:DescribeInstances",
			func(region string) ([]string, error) {
				if region == "ap-tokyo" {
					return nil, sdkErr(code)
				}
				return []string{region}, nil
			})
		require.Error(t, err, "%s: the list would be short without saying so", code)
		assert.Nil(t, got)
		assert.Equal(t, kind, llx.KindOf(err), code)
		assert.Contains(t, err.Error(), "ap-tokyo")
	}
}

func TestForRegionsAbsentAndDeniedFails(t *testing.T) {
	// Synthetic: the only region with the service refuses; no target showed this.
	got, err := forRegions([]string{"ap-guangzhou", "ap-singapore"}, "cvm:DescribeInstances",
		func(region string) ([]string, error) {
			if region == "ap-guangzhou" {
				return nil, sdkErr("UnsupportedRegion")
			}
			return nil, sdkErr("UnauthorizedOperation")
		})
	assert.ErrorIs(t, err, llx.ErrForbidden, "no region was read")
	assert.Nil(t, got)
}

func TestForRegionsServiceAbsentEverywhereIsEmpty(t *testing.T) {
	// Synthetic: the service is offered in no region; no target showed this.
	got, err := forRegions([]string{"ap-guangzhou", "ap-singapore"}, "cvm:DescribeInstances",
		func(region string) ([]string, error) { return nil, sdkErr("UnsupportedRegion") })
	require.NoError(t, err, "a service offered nowhere has truthfully nothing")
	assert.Empty(t, got)
}

func TestForRegionsRecoversPanic(t *testing.T) {
	// Synthetic: one region's listing panics; no target showed this.
	got, err := forRegions([]string{"ap-guangzhou", "ap-singapore"}, "cvm:DescribeInstances",
		func(region string) ([]string, error) {
			if region == "ap-singapore" {
				panic("mapping bug in one region")
			}
			return []string{region}, nil
		})
	require.ErrorContains(t, err, "panic while listing region ap-singapore")
	assert.Nil(t, got)
}

func TestForRegionsNoRegions(t *testing.T) {
	// Synthetic: a region filter that leaves no region; no target showed this.
	got, err := forRegions([]string{}, "cvm:DescribeInstances", func(string) ([]string, error) {
		t.Fatal("no region to call")
		return nil, nil
	})
	require.NoError(t, err)
	assert.Empty(t, got)
}

type fakeRes struct{ id string }

func TestIdIndex(t *testing.T) {
	// Synthetic: a cached list of two resources and a failed list; no target showed this.
	var ix idIndex[*fakeRes]
	list := &plugin.TValue[[]any]{Data: []any{&fakeRes{"a"}, &fakeRes{"b"}}}
	m, err := ix.get(list, func(r *fakeRes) string { return r.id })
	require.NoError(t, err)
	assert.Equal(t, "b", m["b"].id)

	var failing idIndex[*fakeRes]
	boom := errors.New("denied")
	_, err = failing.get(&plugin.TValue[[]any]{Error: boom}, func(r *fakeRes) string { return r.id })
	assert.ErrorIs(t, err, boom, "a lookup through a failed list reports the list's error")
}

func TestTagMapAndStrSlice(t *testing.T) {
	// Synthetic: tags with nil entries, a missing key and a missing value; no target showed this.
	type tag struct{ k, v *string }
	tags := []*tag{{strPtr("env"), strPtr("prod")}, nil, {nil, strPtr("orphan")}, {strPtr("empty"), nil}}
	got := tagMap(tags, func(t *tag) (*string, *string) { return t.k, t.v })
	assert.Equal(t, map[string]any{"env": "prod", "empty": ""}, got)

	assert.Equal(t, []any{"a", "b"}, strSlice([]*string{strPtr("a"), nil, strPtr(""), strPtr("b")}))
}

func TestMultiIndex(t *testing.T) {
	// Synthetic: items with zero, one, and two keys.
	type item struct {
		name string
		keys []string
	}
	a, b, c := &item{"a", []string{"sg-1"}}, &item{"b", []string{"sg-1", "sg-2"}}, &item{"c", nil}
	var ix multiIndex[*item]
	list := &plugin.TValue[[]any]{Data: []any{a, b, c}}
	keys := func(i *item) []string { return i.keys }

	got, err := ix.lookup(list, keys, "sg-1")
	require.NoError(t, err)
	assert.Equal(t, []any{a, b}, got)
	got, err = ix.lookup(list, keys, "sg-2")
	require.NoError(t, err)
	assert.Equal(t, []any{b}, got)
	got, err = ix.lookup(list, keys, "sg-none")
	require.NoError(t, err)
	assert.Equal(t, []any{}, got)
	got, err = ix.lookup(list, keys, "")
	require.NoError(t, err)
	assert.Equal(t, []any{}, got, "an empty key is never indexed")

	got, _ = ix.lookup(list, keys, "sg-1")
	got[0] = nil
	again, _ := ix.lookup(list, keys, "sg-1")
	assert.Equal(t, []any{a, b}, again, "a caller cannot change the index")
}

func TestMultiIndexFailedList(t *testing.T) {
	// Synthetic: a list that failed returns its error.
	var ix multiIndex[*string]
	_, err := ix.lookup(&plugin.TValue[[]any]{Error: errors.New("denied")}, func(*string) []string { return nil }, "x")
	assert.EqualError(t, err, "denied")
}

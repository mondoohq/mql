// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestUserOptionBool(t *testing.T) {
	t.Run("nil map returns false", func(t *testing.T) {
		assert.False(t, userOptionBool(nil, "any"))
	})
	t.Run("missing key returns false", func(t *testing.T) {
		assert.False(t, userOptionBool(map[string]any{"other": true}, "missing"))
	})
	t.Run("true value", func(t *testing.T) {
		assert.True(t, userOptionBool(map[string]any{"k": true}, "k"))
	})
	t.Run("false value", func(t *testing.T) {
		assert.False(t, userOptionBool(map[string]any{"k": false}, "k"))
	})
	t.Run("non-bool string is treated as false", func(t *testing.T) {
		// Keystone may return "true" as a string in some payloads; we
		// treat it as false rather than guess at coercion semantics.
		assert.False(t, userOptionBool(map[string]any{"k": "true"}, "k"))
	})
	t.Run("non-bool number is treated as false", func(t *testing.T) {
		assert.False(t, userOptionBool(map[string]any{"k": 1}, "k"))
	})
}

func TestTimePtr(t *testing.T) {
	t.Run("zero time returns nil", func(t *testing.T) {
		assert.Nil(t, timePtr(time.Time{}))
	})
	t.Run("non-zero time returns pointer", func(t *testing.T) {
		now := time.Now()
		got := timePtr(now)
		if assert.NotNil(t, got) {
			assert.Equal(t, now, *got)
		}
	})
}

func TestExpiredAt(t *testing.T) {
	// Synthetic: fixed times on both sides of an expiry, the instant of the
	// expiry itself, and the zero time an unset expiry arrives as.
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	past := expiredAt(now.Add(-time.Second), now)
	require.NotNil(t, past)
	assert.True(t, *past)

	atExpiry := expiredAt(now, now)
	require.NotNil(t, atExpiry)
	assert.True(t, *atExpiry, "a credential is expired from the instant of its expiry")

	future := expiredAt(now.Add(time.Second), now)
	require.NotNil(t, future)
	assert.False(t, *future)

	otherZone := expiredAt(time.Date(2026, 6, 1, 13, 30, 0, 0, time.FixedZone("plus two", 2*60*60)), now)
	require.NotNil(t, otherZone)
	assert.True(t, *otherZone, "the comparison is by instant, not by wall clock")

	assert.Nil(t, expiredAt(time.Time{}, now), "no expiry is unknown, not false")
}

func TestStringArg(t *testing.T) {
	t.Run("missing key returns false", func(t *testing.T) {
		_, ok := stringArg(map[string]*llx.RawData{}, "id")
		assert.False(t, ok)
	})
	t.Run("nil RawData returns false", func(t *testing.T) {
		_, ok := stringArg(map[string]*llx.RawData{"id": nil}, "id")
		assert.False(t, ok)
	})
	t.Run("string value returns true", func(t *testing.T) {
		v, ok := stringArg(map[string]*llx.RawData{"id": llx.StringData("x")}, "id")
		assert.True(t, ok)
		assert.Equal(t, "x", v)
	})
	t.Run("non-string value returns false", func(t *testing.T) {
		_, ok := stringArg(map[string]*llx.RawData{"id": llx.IntData(7)}, "id")
		assert.False(t, ok)
	})
}

func TestTranslateOpenstackError(t *testing.T) {
	t.Run("nil passes through", func(t *testing.T) {
		assert.NoError(t, translateOpenstackError(nil))
	})
	t.Run("401 swallowed", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 401}
		assert.NoError(t, translateOpenstackError(err))
	})
	t.Run("403 swallowed", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 403}
		assert.NoError(t, translateOpenstackError(err))
	})
	t.Run("404 swallowed (list endpoints treat absent service as empty)", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 404}
		assert.NoError(t, translateOpenstackError(err))
	})
	t.Run("500 propagates", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 500}
		assert.Error(t, translateOpenstackError(err))
	})
	t.Run("non-HTTP error propagates", func(t *testing.T) {
		err := errors.New("dial tcp: connection refused")
		assert.Error(t, translateOpenstackError(err))
	})
}

func TestTranslateGetError(t *testing.T) {
	t.Run("nil passes through", func(t *testing.T) {
		assert.NoError(t, translateGetError(nil))
	})
	t.Run("401 swallowed", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 401}
		assert.NoError(t, translateGetError(err))
	})
	t.Run("403 swallowed", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 403}
		assert.NoError(t, translateGetError(err))
	})
	t.Run("404 propagates so genuine missing resource surfaces", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 404}
		assert.Error(t, translateGetError(err))
	})
	t.Run("500 propagates", func(t *testing.T) {
		err := gophercloud.ErrUnexpectedResponseCode{Actual: 500}
		assert.Error(t, translateGetError(err))
	})
}

func TestDictValue(t *testing.T) {
	attached := time.Date(2026, 12, 30, 20, 31, 5, 0, time.FixedZone("EST", -5*3600))

	// Measured: the shapes that failed with "failed to convert dict to
	// primitive, unsupported child type" on a live cloud, 2026-12-30: a volume
	// attachment (time.Time), a trunk subport and a placement inventory (int).
	t.Run("a time becomes RFC 3339 text in UTC", func(t *testing.T) {
		assert.Equal(t, "2026-12-31T01:31:05Z", dictValue(attached))
		assert.Equal(t, "2026-12-31T01:31:05Z", dictValue(&attached))
	})
	t.Run("integers of every width become int64", func(t *testing.T) {
		assert.Equal(t, int64(100), dictValue(100))
		assert.Equal(t, int64(7), dictValue(int32(7)))
		assert.Equal(t, int64(7), dictValue(uint16(7)))
	})
	t.Run("nested maps and slices are converted", func(t *testing.T) {
		in := []any{map[string]any{"segmentation_id": 100, "attached_at": attached, "tags": []string{"a"}, "used": map[string]int{"VCPU": 2}}}
		want := []any{map[string]any{"segmentation_id": int64(100), "attached_at": "2026-12-31T01:31:05Z", "tags": []any{"a"}, "used": map[string]any{"VCPU": int64(2)}}}
		assert.Equal(t, want, dictSlice(in))
		assert.Empty(t, dictSliceData(in).Result().Error)
	})

	// Synthetic: values no target showed.
	t.Run("a zero time and a nil pointer are null", func(t *testing.T) {
		assert.Nil(t, dictValue(time.Time{}))
		assert.Nil(t, dictValue((*time.Time)(nil)))
		assert.Nil(t, dictValue((*int)(nil)))
	})
	t.Run("float32 and named strings convert", func(t *testing.T) {
		type state string
		assert.Equal(t, float64(1.5), dictValue(float32(1.5)))
		assert.Equal(t, "ACTIVE", dictValue(state("ACTIVE")))
	})
	t.Run("an unsigned value above the int64 range keeps its magnitude", func(t *testing.T) {
		assert.Equal(t, float64(math.MaxUint64), dictValue(uint64(math.MaxUint64)))
		assert.Equal(t, int64(math.MaxInt64), dictValue(uint64(math.MaxInt64)))
	})
	t.Run("nil map and nil slice become empty", func(t *testing.T) {
		assert.Equal(t, map[string]any{}, dictMap(nil))
		assert.Equal(t, []any{}, dictSlice(nil))
	})
}

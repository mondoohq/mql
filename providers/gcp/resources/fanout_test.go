// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

// listFailingIn lists one item per location, except for the failing locations,
// which return err.
func listFailingIn(err error, failing ...string) func(string) ([]any, error) {
	return func(location string) ([]any, error) {
		if slices.Contains(failing, location) {
			return nil, err
		}
		return []any{"item-" + location}, nil
	}
}

func TestFanOutLocationsReportsRealFailures(t *testing.T) {
	for _, code := range []codes.Code{
		codes.ResourceExhausted, codes.Unavailable, codes.Internal, codes.DeadlineExceeded, codes.Unauthenticated,
	} {
		t.Run(code.String(), func(t *testing.T) {
			failure := status.Error(code, "try again")
			res, err := fanOutLocations([]any{"a", "b", "c"}, "things", "x.things.list", listFailingIn(failure, "b"))
			require.ErrorIs(t, err, failure)
			assert.ErrorContains(t, err, "location b")
			assert.Nil(t, res)
		})
	}
}

func TestFanOutLocationsSkipsALocationThatDoesNotAnswer(t *testing.T) {
	for _, code := range []codes.Code{
		codes.PermissionDenied, codes.NotFound, codes.Unimplemented, codes.InvalidArgument, codes.FailedPrecondition,
	} {
		t.Run(code.String(), func(t *testing.T) {
			res, err := fanOutLocations([]any{"a", "b", "c"}, "things", "x.things.list",
				listFailingIn(status.Error(code, "not here"), "b"))
			require.NoError(t, err)
			assert.Equal(t, []any{"item-a", "item-c"}, res)
		})
	}

	t.Run("items read before the refusal are kept", func(t *testing.T) {
		res, err := fanOutLocations([]any{"a", "b"}, "things", "x.things.list", func(location string) ([]any, error) {
			if location == "b" {
				return []any{"page-1"}, status.Error(codes.PermissionDenied, "denied")
			}
			return []any{"item-a"}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []any{"item-a", "page-1"}, res)
	})
}

func TestFanOutLocationsWhenEveryLocationRefuses(t *testing.T) {
	denied := listFailingIn(status.Error(codes.PermissionDenied, "denied"), "a", "b")

	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	res, err := fanOutLocations([]any{"a", "b"}, "things", "x.things.list", denied)
	require.NoError(t, err)
	assert.Empty(t, res)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	_, err = fanOutLocations([]any{"a", "b"}, "things", "x.things.list", denied)
	require.ErrorIs(t, err, llx.ErrForbidden)

	// One location that answers makes the refusals a partial result.
	res, err = fanOutLocations([]any{"a", "b", "c"}, "things", "x.things.list", denied)
	require.NoError(t, err)
	assert.Equal(t, []any{"item-c"}, res)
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

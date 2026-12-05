// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
)

func TestPagedFetch(t *testing.T) {
	t.Run("single page", func(t *testing.T) {
		got, err := pagedFetch(
			func() ([]int, string, bool, error) { return []int{1, 2, 3}, "", false, nil },
			func(string) ([]int, string, bool, error) {
				t.Fatal("next should not be called")
				return nil, "", false, nil
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 3 {
			t.Errorf("got %v, want 3 items", got)
		}
	})

	t.Run("multiple pages accumulate in order", func(t *testing.T) {
		calls := 0
		got, err := pagedFetch(
			func() ([]int, string, bool, error) { return []int{1}, "c1", true, nil },
			func(cursor string) ([]int, string, bool, error) {
				calls++
				switch cursor {
				case "c1":
					return []int{2}, "c2", true, nil
				case "c2":
					return []int{3}, "", false, nil
				default:
					t.Fatalf("unexpected cursor %q", cursor)
					return nil, "", false, nil
				}
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 2 {
			t.Errorf("next called %d times, want 2", calls)
		}
		want := []int{1, 2, 3}
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("got[%d] = %d, want %d", i, got[i], want[i])
			}
		}
	})

	t.Run("first-page error propagates", func(t *testing.T) {
		sentinel := errors.New("boom")
		_, err := pagedFetch(
			func() ([]int, string, bool, error) { return nil, "", false, sentinel },
			func(string) ([]int, string, bool, error) { return nil, "", false, nil },
		)
		if !errors.Is(err, sentinel) {
			t.Errorf("err = %v, want %v", err, sentinel)
		}
	})

	t.Run("continuation error propagates", func(t *testing.T) {
		sentinel := errors.New("boom")
		_, err := pagedFetch(
			func() ([]int, string, bool, error) { return []int{1}, "c1", true, nil },
			func(string) ([]int, string, bool, error) { return nil, "", false, sentinel },
		)
		if !errors.Is(err, sentinel) {
			t.Errorf("err = %v, want %v", err, sentinel)
		}
	})

	t.Run("more pages with an empty cursor stops with an error", func(t *testing.T) {
		// Synthetic: a page claims has_more but returns no cursor.
		_, err := pagedFetch(
			func() ([]int, string, bool, error) { return []int{1}, "", true, nil },
			func(string) ([]int, string, bool, error) {
				t.Fatal("next should not be called without a cursor")
				return nil, "", false, nil
			},
		)
		if err == nil {
			t.Fatal("want an error for has_more without a cursor")
		}
	})

	t.Run("repeated cursor stops with an error", func(t *testing.T) {
		// Synthetic: the continuation returns the cursor it was called with.
		calls := 0
		_, err := pagedFetch(
			func() ([]int, string, bool, error) { return []int{1}, "c1", true, nil },
			func(cursor string) ([]int, string, bool, error) {
				calls++
				if calls > 5 {
					t.Fatal("pagination did not stop on a repeated cursor")
				}
				return []int{2}, cursor, true, nil
			},
		)
		if err == nil {
			t.Fatal("want an error for a repeated cursor")
		}
		if calls != 1 {
			t.Errorf("next called %d times, want 1", calls)
		}
	})
}

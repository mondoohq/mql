// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/utils/syncx"
	"golang.org/x/sync/errgroup"
)

// locationFanOutLimit bounds how many locations one lister asks at a time.
const locationFanOutLimit = 10

// fanOutResult is what one item of a fanOut returned.
type fanOutResult[T any] struct {
	items []T
	err   error
}

// fanOut calls list once per item, at most locationFanOutLimit at a time, and
// returns the results in the order of items.
//
// It is for APIs that reject the locations/- wildcard, where a project has to
// be asked once per location. Every item is called even when another one
// fails, so the caller decides whether an error skips the location or fails
// the field.
func fanOut[S, T any](items []S, list func(S) ([]T, error)) []fanOutResult[T] {
	results := make([]fanOutResult[T], len(items))
	var panics syncx.Panics
	var grp errgroup.Group
	grp.SetLimit(locationFanOutLimit)
	for i, item := range items {
		grp.Go(func() error {
			panics.Catch(func() { results[i].items, results[i].err = list(item) })
			return nil
		})
	}
	_ = grp.Wait()
	panics.Rethrow()
	return results
}

// fanOutAll is fanOut for listers that fail as a whole: it merges the results
// in the order of items and returns the first error in that order.
//
// An error does not stop the other items from being called, and their results
// are dropped, so a list that is expensive per item should stop on its own.
func fanOutAll[S, T any](items []S, list func(S) ([]T, error)) ([]T, error) {
	var res []T
	for _, r := range fanOut(items, list) {
		if r.err != nil {
			return nil, r.err
		}
		res = append(res, r.items...)
	}
	return res, nil
}

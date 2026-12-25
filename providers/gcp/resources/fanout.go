// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"github.com/rs/zerolog/log"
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

// fanOutLocations is fanOut for a list accessor of a location-scoped API.
//
// A location that refuses the call or does not serve the API is logged and
// skipped, keeping what the others returned and what it had returned itself
// (ADR 046 section 8). When every location failed that way and at least one of
// them refused, the refusal goes through listRefusal. Any other error, such as
// an exhausted quota, a 5xx or a timeout, fails the list: a list that is short
// because a call failed looks the same as a complete one.
//
// Entries of locations that are not strings are ignored.
func fanOutLocations(locations []any, kind, permission string, list func(location string) ([]any, error)) ([]any, error) {
	names := make([]string, 0, len(locations))
	for _, l := range locations {
		if name, ok := l.(string); ok {
			names = append(names, name)
		}
	}

	var res []any
	var refused error
	answered := 0
	for i, r := range fanOut(names, list) {
		if r.err != nil {
			if !isInapplicable(r.err) {
				return nil, fmt.Errorf("could not list %s in location %s: %w", kind, names[i], r.err)
			}
			log.Warn().Err(r.err).Str("location", names[i]).Msg("could not list " + kind + ", skipping location")
			if refused == nil && classifyRefusal(r.err) != nil {
				refused = r.err
			}
		} else {
			answered++
		}
		res = append(res, r.items...)
	}
	if answered == 0 && len(res) == 0 && refused != nil {
		return listRefusal(refused, "could not list "+kind+" in any location", permission)
	}
	return res, nil
}

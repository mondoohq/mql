// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"runtime/debug"
	"slices"
	"sync"

	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
)

// regionalConcurrency bounds how many regions one lister queries at a time.
const regionalConcurrency = 5

// regionOutcome is what one region's failed listing means for the result.
type regionOutcome int

const (
	// regionFailed means the answer is unknown: a throttle, a 5xx, a request
	// error. It fails the listing.
	regionFailed regionOutcome = iota
	// regionAbsent means the service is not offered in the region or was
	// never opened for the account. Nothing there is the truthful answer.
	regionAbsent
	// regionDenied means the credential may not read the region. The region
	// is skipped and logged as a gap in the result.
	regionDenied
)

func classifyRegionError(err error) regionOutcome {
	code, ok := sdkErrorCode(err)
	if !ok {
		return regionFailed
	}
	switch {
	case isNotApplicableCode(code):
		return regionAbsent
	case isForbiddenCode(code):
		return regionDenied
	}
	return regionFailed
}

// perRegion runs fn once for every region in scope and returns the results
// concatenated, in region order.
//
// One refused region does not discard the others (ADR 046 §8): a region
// without the service contributes nothing, and a region the credential may
// not read is skipped and logged so the gap is visible. When no region
// answered and at least one refused, the refusal is returned, because an
// empty list would read as an all-clear that was never measured. Any other
// failure fails the listing, which would otherwise be short without saying
// so. A panic in fn fails the listing, not the scan.
//
// permission names the API permission the listing needs, for example
// cvm:DescribeInstances.
func perRegion[T any](runtime *plugin.Runtime, permission string, fn func(region string) ([]T, error)) ([]T, error) {
	conn := runtime.Connection.(*connection.TencentcloudConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, classifyError(err, "cvm:DescribeRegions")
	}
	return forRegions(regions, permission, fn)
}

func forRegions[T any](regions []string, permission string, fn func(region string) ([]T, error)) ([]T, error) {
	type result struct {
		items []T
		err   error
	}
	results := make([]result, len(regions))

	sem := make(chan struct{}, regionalConcurrency)
	var wg sync.WaitGroup
	for i := range regions {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i].items, results[i].err = callRegion(regions[i], fn)
		}(i)
	}
	wg.Wait()

	res := []T{}
	var refusal error
	answered := false
	for i, r := range results {
		if r.err == nil {
			answered = true
			res = append(res, r.items...)
			continue
		}
		switch classifyRegionError(r.err) {
		case regionAbsent:
			log.Debug().Err(r.err).Str("region", regions[i]).Str("permission", permission).
				Msg("tencentcloud> service not available in region")
		case regionDenied:
			log.Warn().Err(r.err).Str("region", regions[i]).Str("permission", permission).
				Msg("tencentcloud> access denied in region, skipping it; results are partial")
			if refusal == nil {
				refusal = r.err
			}
		default:
			return nil, fmt.Errorf("region %s: %w", regions[i], classifyError(r.err, permission))
		}
	}
	if refusal != nil && !answered {
		return nil, classifyError(refusal, permission)
	}
	return res, nil
}

// callRegion invokes fn, turning a panic into an error for that region.
func callRegion[T any](region string, fn func(region string) ([]T, error)) (items []T, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Error().Str("region", region).Interface("panic", r).Str("stack", string(debug.Stack())).
				Msg("tencentcloud> recovered panic while listing region")
			items, err = nil, fmt.Errorf("panic while listing region %s: %v", region, r)
		}
	}()
	return fn(region)
}

// idIndex indexes one cached resource list by ID. It is built once, after
// the list was read; a list that failed returns its error to every lookup.
type idIndex[T any] struct {
	mu sync.Mutex
	m  map[string]T
}

func (ix *idIndex[T]) get(list *plugin.TValue[[]any], key func(T) string) (map[string]T, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.m != nil {
		return ix.m, nil
	}
	if list.Error != nil {
		return nil, list.Error
	}
	m := make(map[string]T, len(list.Data))
	for _, it := range list.Data {
		r := it.(T)
		m[key(r)] = r
	}
	ix.m = m
	return m, nil
}

// multiIndex groups one cached resource list by a key that several items can
// share, such as the VPC of a subnet. An item with several keys (an instance
// in several security groups) is listed under each. It is built once, after
// the list was read; a list that failed returns its error to every lookup.
type multiIndex[T any] struct {
	mu sync.Mutex
	m  map[string][]any
}

func (ix *multiIndex[T]) get(list *plugin.TValue[[]any], keys func(T) []string) (map[string][]any, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.m != nil {
		return ix.m, nil
	}
	if list.Error != nil {
		return nil, list.Error
	}
	m := map[string][]any{}
	for _, it := range list.Data {
		for _, k := range keys(it.(T)) {
			if k != "" {
				m[k] = append(m[k], it)
			}
		}
	}
	ix.m = m
	return m, nil
}

// lookup returns the items listed under key, or an empty list.
func (ix *multiIndex[T]) lookup(list *plugin.TValue[[]any], keys func(T) []string, key string) ([]any, error) {
	m, err := ix.get(list, keys)
	if err != nil {
		return nil, err
	}
	if items, ok := m[key]; ok {
		return slices.Clone(items), nil
	}
	return []any{}, nil
}

// offsetPage adapts a page-numbered walk to an offset/limit API.
func offsetPage(page, size uint64) uint64 {
	return (page - 1) * size
}

// tagMap converts a list of key/value tags into a map. Entries without a key
// are skipped.
func tagMap[T any](tags []*T, kv func(*T) (*string, *string)) map[string]any {
	res := map[string]any{}
	for _, t := range tags {
		if t == nil {
			continue
		}
		k, v := kv(t)
		if k == nil {
			continue
		}
		res[*k] = strVal(v)
	}
	return res
}

func strSlice(ptrs []*string) []any {
	res := make([]any, 0, len(ptrs))
	for _, p := range ptrs {
		if p != nil && *p != "" {
			res = append(res, *p)
		}
	}
	return res
}

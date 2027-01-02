// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"regexp"
	"strings"
	"sync"
)

const (
	// regexCacheMax bounds the number of cached patterns. A pattern usually comes from a
	// policy literal, so the number of distinct patterns is small. A pattern can also come
	// from scanned data, so the cache must not grow without a limit.
	regexCacheMax = 512

	// regexCacheMaxPatternLen skips caching oversized patterns. A pattern derived from
	// scanned data can be large, and cloning it would retain that size for as long as the
	// cache entry lives.
	regexCacheMaxPatternLen = 4 * 1024
)

var (
	regexCache     sync.Map // map[string]*regexp.Regexp
	regexCacheMu   sync.Mutex
	regexCacheKeys [regexCacheMax]string
	regexCacheNext int
	regexCacheLen  int
)

// compiledRegex returns the compiled form of pattern. Repeated calls with the same pattern
// come from per-element predicates such as where(_ == /re/) and from inline regex operands
// evaluated per row; compiling the pattern once instead of on every evaluation is wasteful
// (one compile allocates about 12 KB).
//
// Cached patterns are cloned so a substring of a large string does not keep the whole source
// string alive. Patterns over regexCacheMaxPatternLen are compiled but not cached.
//
// It panics on an invalid pattern, exactly like the regexp.MustCompile call it replaces.
func compiledRegex(pattern string) *regexp.Regexp {
	if v, ok := regexCache.Load(pattern); ok {
		return v.(*regexp.Regexp)
	}

	if len(pattern) > regexCacheMaxPatternLen {
		return regexp.MustCompile(pattern)
	}

	cloned := strings.Clone(pattern)
	r := regexp.MustCompile(cloned)

	regexCacheMu.Lock()
	defer regexCacheMu.Unlock()
	if v, ok := regexCache.Load(cloned); ok {
		return v.(*regexp.Regexp)
	}
	if regexCacheLen == regexCacheMax {
		regexCache.Delete(regexCacheKeys[regexCacheNext])
	} else {
		regexCacheLen++
	}
	regexCache.Store(cloned, r)
	regexCacheKeys[regexCacheNext] = cloned
	regexCacheNext = (regexCacheNext + 1) % regexCacheMax
	return r
}

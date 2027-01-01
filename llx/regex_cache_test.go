// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompiledRegexMatchesMustCompile(t *testing.T) {
	patterns := []string{
		`^abc$`,
		`(?i)Hello`,
		`[0-9]+`,
		`^/usr/lib/package-[0-9]+/module_[0-9]+\.so$`,
		`a|b`,
		``,
		`\d{2,4}`,
	}
	inputs := []string{"abc", "hello", "HELLO", "42", "/usr/lib/package-1/module_2.so", "", "1234", "b"}

	for _, pattern := range patterns {
		want := regexp.MustCompile(pattern)
		got := compiledRegex(pattern)
		for _, in := range inputs {
			assert.Equal(t, want.MatchString(in), got.MatchString(in),
				"pattern %q input %q", pattern, in)
		}
	}
}

func TestCompiledRegexReturnsTheSameInstance(t *testing.T) {
	const pattern = `^cache-me$`
	first := compiledRegex(pattern)
	second := compiledRegex(pattern)
	assert.Same(t, first, second)
}

func TestCompiledRegexPanicsOnInvalidPattern(t *testing.T) {
	// The previous code used regexp.MustCompile, so an invalid pattern must still panic.
	assert.Panics(t, func() { compiledRegex(`[`) })
}

func regexCacheCount() int {
	count := 0
	regexCache.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}

func TestCompiledRegexIsBounded(t *testing.T) {
	for i := 0; i < regexCacheMax*3; i++ {
		r := compiledRegex(`^bounded-` + strconv.Itoa(i) + `-[0-9]+$`)
		require.NotNil(t, r)
		assert.True(t, r.MatchString("bounded-"+strconv.Itoa(i)+"-7"))
	}
	assert.LessOrEqual(t, regexCacheCount(), regexCacheMax, "cache grew past its bound")
}

func TestCompiledRegexDoesNotCacheOversizedPatterns(t *testing.T) {
	pattern := "^" + strings.Repeat("a", regexCacheMaxPatternLen) + "$"
	before := regexCacheCount()
	assert.True(t, compiledRegex(pattern).MatchString(strings.Repeat("a", regexCacheMaxPatternLen)))
	assert.Equal(t, before, regexCacheCount())
}

func TestCompiledRegexClonesCachedPattern(t *testing.T) {
	const suffix = `^unique-clone-test$`
	source := strings.Repeat("x", 1<<20) + suffix
	pattern := source[len(source)-len(suffix):]
	compiledRegex(pattern)

	var cachedKey string
	regexCache.Range(func(k, _ any) bool {
		if key := k.(string); key == suffix {
			cachedKey = key
			return false
		}
		return true
	})
	require.NotEmpty(t, cachedKey)
	// The cached key must be a fresh clone, not a substring of the 1 MiB source
	// string that would keep the whole source alive.
	assert.False(t, unsafe.StringData(pattern) == unsafe.StringData(cachedKey),
		"cached key shares storage with the source string")
}

func TestCompiledRegexConcurrentOversized(t *testing.T) {
	pattern := "^" + strings.Repeat("b", regexCacheMaxPatternLen) + "$"
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.True(t, compiledRegex(pattern).MatchString(strings.Repeat("b", regexCacheMaxPatternLen)))
		}()
	}
	wg.Wait()
}

func TestCompiledRegexEvictsOldest(t *testing.T) {
	patterns := make([]string, regexCacheMax)
	for i := range patterns {
		patterns[i] = fmt.Sprintf(`^eviction-%s-%d$`, t.Name(), i)
		compiledRegex(patterns[i])
	}
	first := compiledRegex(patterns[0])
	last := compiledRegex(patterns[regexCacheMax-1])
	compiledRegex(fmt.Sprintf(`^eviction-%s-new$`, t.Name()))
	reloaded := compiledRegex(patterns[0])
	assert.NotSame(t, first, reloaded)
	assert.Same(t, last, compiledRegex(patterns[regexCacheMax-1]))
}

func TestCompiledRegexConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				pattern := `^concurrent-` + strconv.Itoa(j%8) + `$`
				assert.True(t, compiledRegex(pattern).MatchString(fmt.Sprintf("concurrent-%d", j%8)))
			}
		}(i)
	}
	wg.Wait()
}

func TestOpStringCmpRegexUnchanged(t *testing.T) {
	cases := []struct {
		value, pattern string
		expected       bool
	}{
		{"abc", `^abc$`, true},
		{"abcd", `^abc$`, false},
		{"HELLO", `(?i)hello`, true},
		{"nothing", `[0-9]+`, false},
		{"a1", `[0-9]+`, true},
	}
	for _, c := range cases {
		assert.Equal(t, c.expected, opStringCmpRegex(c.value, c.pattern), "%q =~ %q", c.value, c.pattern)
		assert.Equal(t, c.expected, opRegexCmpString(c.pattern, c.value), "%q =~ %q", c.pattern, c.value)
	}
}

// BenchmarkOpStringCmpRegexRepeatedScalar measures repeated scalar regex matches against
// the same pattern. It models per-element predicates such as where(_ == /re/), not a 5,000
// element array comparison: array comparison operators only accept single-element arrays.
func BenchmarkOpStringCmpRegexRepeatedScalar(b *testing.B) {
	inputs := make([]string, 0, 5000)
	for i := 0; i < 5000; i++ {
		inputs = append(inputs, fmt.Sprintf("/usr/lib/package-%d/module_%d.so", i%50, i))
	}
	const pattern = `^/usr/lib/package-[0-9]+/module_[0-9]+\.so$`

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, in := range inputs {
			if !opStringCmpRegex(in, pattern) {
				b.Fatal("no match")
			}
		}
	}
}

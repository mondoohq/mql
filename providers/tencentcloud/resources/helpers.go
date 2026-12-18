// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// chinaStandardTime is the zone of the timestamps Tencent Cloud APIs return
// without an offset ("2019-08-27 16:32:34"). A fixed zone avoids depending on
// the tz database being present on the scanning host.
var chinaStandardTime = time.FixedZone("CST", 8*60*60)

// tencentTimeLayouts are the timestamp formats Tencent Cloud APIs return.
// Layouts without an offset are read as China Standard Time.
var tencentTimeLayouts = []string{
	time.RFC3339,
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05",
	"2006-01-02",
}

// parseTencentTime parses a Tencent Cloud timestamp. A nil, empty, zero
// ("0000-00-00 00:00:00") or unparseable value yields nil rather than a
// fabricated date.
func parseTencentTime(s *string) *time.Time {
	if s == nil {
		return nil
	}
	v := strings.TrimSpace(*s)
	if v == "" || strings.HasPrefix(v, "0000-00-00") {
		return nil
	}
	for _, layout := range tencentTimeLayouts {
		if t, err := time.ParseInLocation(layout, v, chinaStandardTime); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// epochAuto converts an epoch timestamp that may be in seconds or in
// milliseconds. Anything above 1e12 (September 2001 in milliseconds) is taken
// as milliseconds. A nil or zero value yields nil.
func epochAuto(v *uint64) *time.Time {
	if v == nil || *v == 0 {
		return nil
	}
	var t time.Time
	if *v > 1e12 {
		t = time.UnixMilli(int64(*v)).UTC()
	} else {
		t = time.Unix(int64(*v), 0).UTC()
	}
	return &t
}

func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// u64Val narrows an SDK *uint64 to the int64 MQL integers use; nil is 0. The
// values it carries (UINs, IDs, counts, sizes) stay far below math.MaxInt64,
// so the narrowing never wraps in practice.
func u64Val(v *uint64) int64 {
	if v == nil {
		return 0
	}
	return int64(*v)
}

// maxPages bounds every page-numbered walk, so a service that never reports
// the end cannot keep a scan busy forever.
const maxPages = 1000

// pageAll walks a page-numbered listing, starting at page 1. fetch returns the
// items of one page and the total the service reports. key identifies an item;
// a page that brings no item not seen before ends the walk with an error, so
// a service that ignores the page number cannot multiply one page into the
// total.
func pageAll[T any](pageSize uint64, key func(T) string, fetch func(page, size uint64) ([]T, uint64, error)) ([]T, error) {
	all := []T{}
	seen := map[string]bool{}
	for page := uint64(1); page <= maxPages; page++ {
		items, total, err := fetch(page, pageSize)
		if err != nil {
			return nil, err
		}
		fresh := 0
		for _, it := range items {
			k := key(it)
			if seen[k] {
				continue
			}
			seen[k] = true
			all = append(all, it)
			fresh++
		}
		// The reported total decides the end. A short page only ends the walk
		// when the service reports no total, because a service may cap the
		// page size below the one requested.
		if len(items) == 0 || (total > 0 && uint64(len(all)) >= total) ||
			(total == 0 && uint64(len(items)) < pageSize) {
			return all, nil
		}
		if fresh == 0 {
			return nil, fmt.Errorf("page %d repeated earlier items; the listing does not advance", page)
		}
	}
	return nil, fmt.Errorf("listing did not end after %d pages", maxPages)
}

// selector is one field an init can select a resource by: the argument name
// and the value the listed resource holds for it (a string or an int64).
type selector[T any] struct {
	arg   string
	value func(T) any
}

// selectFromList is the init of a resource a parent lists. It resolves
// `<resource>(<arg>: <value>)` through the parent's cached list, so a lookup
// costs no API call beyond the listing, and returns the listed resource. Every
// given selector must match. Arguments complete enough to build the resource
// pass through unchanged. A value that matches nothing is a not-found error,
// never a blank resource.
func selectFromList[T plugin.Resource](resource string, args map[string]*llx.RawData, list func() ([]any, error), selectors ...selector[T]) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	byArg := make(map[string]selector[T], len(selectors))
	names := make([]string, 0, len(selectors))
	for _, s := range selectors {
		byArg[s.arg] = s
		names = append(names, s.arg)
	}
	type want struct {
		sel   selector[T]
		value any
	}
	wants := []want{}
	for k, v := range args {
		if v == nil || v.Value == nil {
			continue
		}
		s, ok := byArg[k]
		if !ok {
			return nil, nil, fmt.Errorf("%s cannot be selected by %s, use %s", resource, k, strings.Join(names, " or "))
		}
		wants = append(wants, want{sel: s, value: v.Value})
	}
	if len(wants) == 0 {
		return nil, nil, fmt.Errorf("%s requires %s", resource, strings.Join(names, " or "))
	}
	sort.Slice(wants, func(i, j int) bool { return wants[i].sel.arg < wants[j].sel.arg })

	items, err := list()
	if err != nil {
		return nil, nil, err
	}
	for _, it := range items {
		r, ok := it.(T)
		if !ok {
			continue
		}
		match := true
		for _, w := range wants {
			if w.sel.value(r) != w.value {
				match = false
				break
			}
		}
		if match {
			return nil, r, nil
		}
	}
	parts := make([]string, 0, len(wants))
	for _, w := range wants {
		parts = append(parts, w.sel.arg+" "+selectorText(w.value))
	}
	return nil, nil, fmt.Errorf("%s with %s not found", resource, strings.Join(parts, " and "))
}

func selectorText(v any) string {
	switch x := v.(type) {
	case string:
		return strconv.Quote(x)
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return fmt.Sprintf("%v", v)
}

// listOf adapts a cached list field to selectFromList.
func listOf(list *plugin.TValue[[]any]) ([]any, error) {
	if list.Error != nil {
		return nil, list.Error
	}
	return list.Data, nil
}

// nonEmpty returns nil for a nil or empty string, so an absent ID reads as
// null rather than as an empty string.
func nonEmpty(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

// rootList adapts a list field of a service root resource (tencentcloud.tke,
// tencentcloud.mysql, ...) to selectFromList.
func rootList[R plugin.Resource](runtime *plugin.Runtime, root string, get func(R) *plugin.TValue[[]any]) func() ([]any, error) {
	return func() ([]any, error) {
		res, err := CreateResource(runtime, root, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		return listOf(get(res.(R)))
	}
}

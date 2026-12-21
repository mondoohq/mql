// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"slices"
	"sort"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/util/filteropts"
)

// The --filters keys the provider understands. A label key follows the prefix,
// so `label:env=prod,staging` selects resources whose env label is prod or
// staging.
const (
	FilterLabelPrefix        = "label:"
	FilterExcludeLabelPrefix = "exclude:label:"
	FilterLocations          = "locations"
	FilterExcludeLocations   = "exclude:locations"
)

// DiscoveryFilters narrows which objects discovery turns into assets, and which
// objects the matching MQL lists (hetzner.servers, hetzner.firewalls,
// hetzner.loadBalancers, hetzner.storageBoxes) return, so a scan and a plain
// query see the same set.
//
// Include labels are combined the way a Hetzner label selector combines them:
// every label key must match, and a key with several values matches any of
// them. An exclude label drops a resource that carries the key with any of the
// listed values, whatever the include filters say. Locations are Hetzner
// location names (fsn1, nbg1, hel1, ash, hil, sin).
type DiscoveryFilters struct {
	Labels           map[string][]string
	ExcludeLabels    map[string][]string
	Locations        []string
	ExcludeLocations []string
}

// DiscoveryFiltersFromOpts reads the filter set out of the connection options
// that ParseCLI populated from --filters.
func DiscoveryFiltersFromOpts(opts map[string]string) DiscoveryFilters {
	return DiscoveryFilters{
		Labels:           parseLabelOpts(opts, FilterLabelPrefix),
		ExcludeLabels:    parseLabelOpts(opts, FilterExcludeLabelPrefix),
		Locations:        filteropts.ParseCsvSliceOpt(opts, FilterLocations),
		ExcludeLocations: filteropts.ParseCsvSliceOpt(opts, FilterExcludeLocations),
	}
}

// IsFilterOpt reports whether a --filters key is one the provider reads.
func IsFilterOpt(key string) bool {
	switch {
	case key == FilterLocations, key == FilterExcludeLocations:
		return true
	case strings.HasPrefix(key, FilterExcludeLabelPrefix):
		return len(key) > len(FilterExcludeLabelPrefix)
	case strings.HasPrefix(key, FilterLabelPrefix):
		return len(key) > len(FilterLabelPrefix)
	}
	return false
}

// parseLabelOpts collects the options sharing a prefix into label key → values.
// Empty values are dropped, and a key left with no values is not a filter.
func parseLabelOpts(opts map[string]string, prefix string) map[string][]string {
	res := map[string][]string{}
	for k, v := range opts {
		key, ok := strings.CutPrefix(k, prefix)
		if !ok || key == "" {
			continue
		}
		for val := range strings.SplitSeq(v, ",") {
			if val = strings.TrimSpace(val); val != "" {
				res[key] = append(res[key], val)
			}
		}
	}
	return res
}

// HasFilters reports whether any filter was set, so an unfiltered listing can
// keep using the shared, unfiltered project list.
func (f DiscoveryFilters) HasFilters() bool {
	return len(f.Labels) > 0 || len(f.ExcludeLabels) > 0 ||
		len(f.Locations) > 0 || len(f.ExcludeLocations) > 0
}

// LabelSelector renders the include labels as a Hetzner label selector, so the
// API returns only the matching resources. Keys are sorted to keep the
// request stable. Exclude labels are not part of it: they are applied to the
// returned objects by IsFilteredOut, which keeps resources that lack the key.
func (f DiscoveryFilters) LabelSelector() string {
	if len(f.Labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(f.Labels))
	for k := range f.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		vals := f.Labels[k]
		if len(vals) == 1 {
			parts = append(parts, k+"=="+vals[0])
			continue
		}
		parts = append(parts, k+" in ("+strings.Join(vals, ",")+")")
	}
	return strings.Join(parts, ",")
}

// IsFilteredOut reports whether a resource in the given location and carrying
// the given labels should be skipped.
//
// An empty location means the resource has no location at all (firewalls are
// project-wide), and location filters leave those alone. Labels are checked
// again here although the API already applied the selector: a listing served
// from the shared project list never went through the selector, and this keeps
// both paths answering the same.
func (f DiscoveryFilters) IsFilteredOut(location string, labels map[string]string) bool {
	if location != "" {
		if len(f.Locations) > 0 && !slices.Contains(f.Locations, location) {
			return true
		}
		if slices.Contains(f.ExcludeLocations, location) {
			return true
		}
	}
	for k, vals := range f.Labels {
		v, ok := labels[k]
		if !ok || !slices.Contains(vals, v) {
			return true
		}
	}
	for k, vals := range f.ExcludeLabels {
		if v, ok := labels[k]; ok && slices.Contains(vals, v) {
			return true
		}
	}
	return false
}

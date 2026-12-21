// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: --filters values a user can pass; no target showed these.
func TestDiscoveryFiltersFromOpts(t *testing.T) {
	f := DiscoveryFiltersFromOpts(map[string]string{
		"label:env":               "prod,staging",
		"label:team":              "web",
		"label:":                  "ignored",
		"label:empty":             "",
		"exclude:label:temp":      "true",
		"locations":               "fsn1,nbg1",
		"exclude:locations":       "ash",
		"regions":                 "not-a-hetzner-key",
		"exclude:label:":          "ignored",
		OPTION_ENDPOINT:           "https://example.test",
		"label:spaced":            " a , ,b ",
		"exclude:label:lifecycle": "temporary",
	})

	assert.Equal(t, map[string][]string{
		"env":    {"prod", "staging"},
		"team":   {"web"},
		"spaced": {"a", "b"},
	}, f.Labels)
	assert.Equal(t, map[string][]string{
		"temp":      {"true"},
		"lifecycle": {"temporary"},
	}, f.ExcludeLabels)
	assert.Equal(t, []string{"fsn1", "nbg1"}, f.Locations)
	assert.Equal(t, []string{"ash"}, f.ExcludeLocations)
	assert.True(t, f.HasFilters())

	assert.False(t, DiscoveryFiltersFromOpts(nil).HasFilters())
	assert.False(t, DiscoveryFiltersFromOpts(map[string]string{OPTION_TOKEN: "x"}).HasFilters())
}

func TestIsFilterOpt(t *testing.T) {
	for _, k := range []string{"label:env", "exclude:label:env", "locations", "exclude:locations"} {
		assert.True(t, IsFilterOpt(k), k)
	}
	for _, k := range []string{"label:", "exclude:label:", "tag:env", "regions", "exclude:regions", "location", ""} {
		assert.False(t, IsFilterOpt(k), k)
	}
}

func TestLabelSelector(t *testing.T) {
	assert.Empty(t, DiscoveryFilters{}.LabelSelector())
	// Exclude labels stay out of the selector: they are applied to the returned
	// objects, which keeps resources that lack the label.
	assert.Empty(t, DiscoveryFilters{ExcludeLabels: map[string][]string{"temp": {"true"}}}.LabelSelector())

	assert.Equal(t, "env==prod", DiscoveryFilters{
		Labels: map[string][]string{"env": {"prod"}},
	}.LabelSelector())

	// Keys sorted, several values become a set match, keys are ANDed with ",".
	assert.Equal(t, "env in (prod,staging),team==web", DiscoveryFilters{
		Labels: map[string][]string{"team": {"web"}, "env": {"prod", "staging"}},
	}.LabelSelector())
}

func TestIsFilteredOut(t *testing.T) {
	prodWeb := map[string]string{"env": "prod", "team": "web"}

	t.Run("no filters keeps everything", func(t *testing.T) {
		f := DiscoveryFilters{}
		assert.False(t, f.IsFilteredOut("fsn1", prodWeb))
		assert.False(t, f.IsFilteredOut("", nil))
	})

	t.Run("include labels: every key must match one of its values", func(t *testing.T) {
		f := DiscoveryFilters{Labels: map[string][]string{"env": {"prod", "staging"}, "team": {"web"}}}
		assert.False(t, f.IsFilteredOut("", prodWeb))
		assert.False(t, f.IsFilteredOut("", map[string]string{"env": "staging", "team": "web"}))
		assert.True(t, f.IsFilteredOut("", map[string]string{"env": "prod"}), "team key missing")
		assert.True(t, f.IsFilteredOut("", map[string]string{"env": "dev", "team": "web"}), "env value not listed")
		assert.True(t, f.IsFilteredOut("", nil), "an unlabelled resource cannot satisfy an include label")
	})

	t.Run("exclude labels drop a match and keep resources without the key", func(t *testing.T) {
		f := DiscoveryFilters{ExcludeLabels: map[string][]string{"lifecycle": {"temporary", "test"}}}
		assert.True(t, f.IsFilteredOut("", map[string]string{"lifecycle": "test"}))
		assert.False(t, f.IsFilteredOut("", map[string]string{"lifecycle": "permanent"}))
		assert.False(t, f.IsFilteredOut("", prodWeb))
	})

	t.Run("exclude wins over include", func(t *testing.T) {
		f := DiscoveryFilters{
			Labels:        map[string][]string{"env": {"prod"}},
			ExcludeLabels: map[string][]string{"team": {"web"}},
		}
		assert.True(t, f.IsFilteredOut("", prodWeb))
		assert.False(t, f.IsFilteredOut("", map[string]string{"env": "prod", "team": "db"}))
	})

	t.Run("locations", func(t *testing.T) {
		f := DiscoveryFilters{Locations: []string{"fsn1", "nbg1"}, ExcludeLocations: []string{"nbg1"}}
		assert.False(t, f.IsFilteredOut("fsn1", nil))
		assert.True(t, f.IsFilteredOut("hel1", nil), "not an included location")
		assert.True(t, f.IsFilteredOut("nbg1", nil), "excluded location wins over include")
		assert.False(t, f.IsFilteredOut("", nil), "a resource without a location is left alone")
	})

	t.Run("exclude locations alone", func(t *testing.T) {
		f := DiscoveryFilters{ExcludeLocations: []string{"ash"}}
		assert.True(t, f.IsFilteredOut("ash", nil))
		assert.False(t, f.IsFilteredOut("fsn1", nil))
	})
}

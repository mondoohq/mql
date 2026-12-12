// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// filtersFlag builds the --filters key-value flag the CLI hands to ParseCLI.
func filtersFlag(kv map[string]string) map[string]*llx.Primitive {
	m := map[string]*llx.Primitive{}
	for k, v := range kv {
		m[k] = llx.StringPrimitive(v)
	}
	return map[string]*llx.Primitive{"filters": {Map: m}}
}

func TestParseFlagsToFiltersOpts(t *testing.T) {
	t.Run("returns no options when the flag is absent", func(t *testing.T) {
		assert.Empty(t, parseFlagsToFiltersOpts(map[string]*llx.Primitive{}))
	})

	t.Run("returns no options for an empty filter map", func(t *testing.T) {
		assert.Empty(t, parseFlagsToFiltersOpts(filtersFlag(nil)))
	})

	t.Run("keeps the supported filter keys", func(t *testing.T) {
		want := map[string]string{
			"regions":          "nyc1,sfo3",
			"exclude:regions":  "ams3",
			"tags":             "production",
			"exclude:tags":     "temporary",
			"projects":         "web,4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679",
			"exclude:projects": "sandbox",
		}
		assert.Equal(t, want, parseFlagsToFiltersOpts(filtersFlag(want)))
	})

	// Every filter the connection reads must survive the CLI parse. The
	// project filters shipped in 14.14.0 without an entry here, so
	// `--filters projects=...` was dropped before the connection saw it.
	t.Run("every filter the connection reads gets through", func(t *testing.T) {
		f := connection.DiscoveryFiltersFromOpts(parseFlagsToFiltersOpts(filtersFlag(map[string]string{
			"regions":          "nyc1",
			"exclude:regions":  "ams3",
			"tags":             "production",
			"exclude:tags":     "temporary",
			"projects":         "web",
			"exclude:projects": "sandbox",
		}))).General
		assert.Equal(t, []string{"nyc1"}, f.Regions)
		assert.Equal(t, []string{"ams3"}, f.ExcludeRegions)
		assert.Equal(t, []string{"production"}, f.Tags)
		assert.Equal(t, []string{"temporary"}, f.ExcludeTags)
		assert.Equal(t, []string{"web"}, f.Projects)
		assert.Equal(t, []string{"sandbox"}, f.ExcludeProjects)
	})

	t.Run("drops unknown keys so a typo does not look accepted", func(t *testing.T) {
		opts := parseFlagsToFiltersOpts(filtersFlag(map[string]string{
			"region": "nyc1",
			"tag":    "production",
		}))
		assert.Empty(t, opts)
	})
}

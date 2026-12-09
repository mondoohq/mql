// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// Synthetic: app region shaped as in the DigitalOcean API reference (slug
// "nyc", data_centers ["nyc1", "nyc3"]); no live account was available.
func TestSkipApp(t *testing.T) {
	nycApp := &godo.App{Region: &godo.AppRegion{Slug: "nyc", DataCenters: []string{"nyc1", "nyc3"}}}

	t.Run("datacenter filter matches the app region", func(t *testing.T) {
		assert.False(t, skipApp(connection.GeneralDiscoveryFilters{Regions: []string{"nyc1"}}, nycApp))
	})
	t.Run("slug filter matches the app region", func(t *testing.T) {
		assert.False(t, skipApp(connection.GeneralDiscoveryFilters{Regions: []string{"nyc"}}, nycApp))
	})
	t.Run("other region drops the app", func(t *testing.T) {
		assert.True(t, skipApp(connection.GeneralDiscoveryFilters{Regions: []string{"ams3"}}, nycApp))
	})
	t.Run("include-tag filter drops the untagged app", func(t *testing.T) {
		assert.True(t, skipApp(connection.GeneralDiscoveryFilters{Tags: []string{"production"}}, nycApp))
	})
	t.Run("app without a region is left alone by region filters", func(t *testing.T) {
		assert.False(t, skipApp(connection.GeneralDiscoveryFilters{Regions: []string{"nyc1"}}, &godo.App{}))
	})
}

// Synthetic: namespaces report datacenter slugs as their region.
func TestSkipFunctionNamespace(t *testing.T) {
	ns := &godo.FunctionsNamespace{Region: "nyc1"}
	assert.False(t, skipFunctionNamespace(connection.GeneralDiscoveryFilters{Regions: []string{"nyc1"}}, ns))
	assert.True(t, skipFunctionNamespace(connection.GeneralDiscoveryFilters{Regions: []string{"sfo3"}}, ns))
	assert.True(t, skipFunctionNamespace(connection.GeneralDiscoveryFilters{Tags: []string{"production"}}, ns))
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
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

// Synthetic: MicroDroplets report a datacenter slug as their region and carry
// tags, as in the DigitalOcean API reference; no live account was available.
func TestSkipMicroDroplet(t *testing.T) {
	md := &godo.MicroVM{Region: "nyc1", Tags: []string{"web"}}
	assert.False(t, skipMicroDroplet(connection.GeneralDiscoveryFilters{Regions: []string{"nyc1"}}, md))
	assert.True(t, skipMicroDroplet(connection.GeneralDiscoveryFilters{Regions: []string{"sfo3"}}, md))
	assert.False(t, skipMicroDroplet(connection.GeneralDiscoveryFilters{Tags: []string{"web"}}, md))
	assert.True(t, skipMicroDroplet(connection.GeneralDiscoveryFilters{Tags: []string{"production"}}, md))
	assert.True(t, skipMicroDroplet(connection.GeneralDiscoveryFilters{ExcludeTags: []string{"web"}}, md))
}

// Synthetic account with two projects; URNs follow the DigitalOcean API
// reference for project resources ("do:kubernetes:<uuid>", "do:space:<name>").
func projectFilter(t *testing.T, f connection.GeneralDiscoveryFilters) objectFilter {
	t.Helper()
	projects := []godo.Project{{ID: "proj-web", Name: "web"}, {ID: "proj-data", Name: "data"}}
	assignments := map[string][]string{
		"proj-web":  {"do:kubernetes:k8s-web"},
		"proj-data": {"do:kubernetes:k8s-data", "do:space:data-exports"},
	}
	scope, err := connection.ResolveProjectScope(t.Context(), f,
		func(context.Context) ([]godo.Project, error) { return projects, nil },
		func(_ context.Context, id string) ([]string, error) { return assignments[id], nil })
	if err != nil {
		t.Fatal(err)
	}
	return objectFilter{general: f, projects: scope}
}

func TestObjectFilterProjects(t *testing.T) {
	web := projectFilter(t, connection.GeneralDiscoveryFilters{Projects: []string{"web"}})

	t.Run("objects with a project_id", func(t *testing.T) {
		assert.False(t, web.skipDatabase(&godo.Database{ProjectID: "proj-web"}))
		assert.True(t, web.skipDatabase(&godo.Database{ProjectID: "proj-data"}))
		assert.False(t, web.skipLoadBalancer(&godo.LoadBalancer{ProjectID: "proj-web"}))
		assert.True(t, web.skipLoadBalancer(&godo.LoadBalancer{ProjectID: "proj-data"}))
		assert.False(t, web.skipApp(&godo.App{ProjectID: "proj-web"}))
		assert.True(t, web.skipApp(&godo.App{ProjectID: "proj-data"}))
		assert.False(t, web.skipGradientaiAgent(&godo.Agent{ProjectId: "proj-web"}))
		assert.True(t, web.skipGradientaiAgent(&godo.Agent{ProjectId: "proj-data"}))
	})
	t.Run("objects matched through the assignments", func(t *testing.T) {
		assert.False(t, web.skipKubernetesCluster(&godo.KubernetesCluster{ID: "k8s-web"}))
		assert.True(t, web.skipKubernetesCluster(&godo.KubernetesCluster{ID: "k8s-data"}))
		assert.True(t, web.skipSpacesBucket("data-exports"))
		assert.True(t, web.skipSpacesBucket(""))
	})
	t.Run("objects that cannot belong to a project", func(t *testing.T) {
		assert.True(t, web.skipFirewall(&godo.Firewall{}))
		assert.True(t, web.skipFunctionNamespace(&godo.FunctionsNamespace{}))
		assert.True(t, web.skipMicroDroplet(&godo.MicroVM{}))
	})

	t.Run("exclude leaves project-less objects and other projects alone", func(t *testing.T) {
		notData := projectFilter(t, connection.GeneralDiscoveryFilters{ExcludeProjects: []string{"data"}})
		assert.False(t, notData.skipFirewall(&godo.Firewall{}))
		assert.False(t, notData.skipFunctionNamespace(&godo.FunctionsNamespace{}))
		assert.False(t, notData.skipMicroDroplet(&godo.MicroVM{}))
		assert.False(t, notData.skipKubernetesCluster(&godo.KubernetesCluster{ID: "k8s-web"}))
		assert.True(t, notData.skipKubernetesCluster(&godo.KubernetesCluster{ID: "k8s-data"}))
		assert.False(t, notData.skipSpacesBucket("web-assets"))
		assert.True(t, notData.skipSpacesBucket("data-exports"))
	})

	t.Run("region and tag filters still apply", func(t *testing.T) {
		f := projectFilter(t, connection.GeneralDiscoveryFilters{Projects: []string{"web"}, Regions: []string{"nyc1"}})
		assert.True(t, f.skipDatabase(&godo.Database{ProjectID: "proj-web", RegionSlug: "sfo3"}))
		assert.False(t, f.skipDatabase(&godo.Database{ProjectID: "proj-web", RegionSlug: "nyc1"}))
	})

	t.Run("no project filter admits everything", func(t *testing.T) {
		none := objectFilter{}
		assert.False(t, none.skipFirewall(&godo.Firewall{}))
		assert.False(t, none.skipKubernetesCluster(&godo.KubernetesCluster{ID: "k8s-data"}))
		assert.False(t, none.skipSpacesBucket("data-exports"))
	})
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// The helpers below decide whether a discovery-target object survives the
// --filters selection. Discovery enumerates each service itself rather than
// reading back through the MQL listers, so both paths call these shims to
// guarantee they derive the same region and tag set from a given object. A
// filtered scan and a plain query therefore return the same resources.
//
// Objects with no region (cloud firewalls are account-global) pass "" so
// region filters leave them alone; see GeneralDiscoveryFilters.IsFilteredOut.

func skipDatabase(f connection.GeneralDiscoveryFilters, db *godo.Database) bool {
	return f.IsFilteredOut(db.RegionSlug, db.Tags)
}

func skipKubernetesCluster(f connection.GeneralDiscoveryFilters, c *godo.KubernetesCluster) bool {
	if c == nil {
		return false
	}
	return f.IsFilteredOut(c.RegionSlug, c.Tags)
}

func skipLoadBalancer(f connection.GeneralDiscoveryFilters, lb *godo.LoadBalancer) bool {
	region := ""
	if lb.Region != nil {
		region = lb.Region.Slug
	}
	return f.IsFilteredOut(region, lb.Tags)
}

// skipFirewall filters on tags only. Cloud firewalls are account-global, so
// they carry no region to match against.
func skipFirewall(f connection.GeneralDiscoveryFilters, fw *godo.Firewall) bool {
	return f.IsFilteredOut("", fw.Tags)
}

func skipGradientaiAgent(f connection.GeneralDiscoveryFilters, a *godo.Agent) bool {
	return f.IsFilteredOut(a.Region, a.Tags)
}

// skipApp filters on region only; apps carry no tags, so an include-tag filter
// drops every app. App Platform regions use their own coarse slugs ("nyc",
// "ams") rather than the datacenter slugs ("nyc1", "ams3") the rest of the
// account uses, so the app matches a region filter on its slug or on any
// datacenter the region spans. Without that, `regions=nyc1` would drop every
// app in nyc.
func skipApp(f connection.GeneralDiscoveryFilters, app *godo.App) bool {
	regions := []string{}
	if app.Region != nil {
		if app.Region.Slug != "" {
			regions = append(regions, app.Region.Slug)
		}
		for _, dc := range app.Region.DataCenters {
			if dc != "" {
				regions = append(regions, dc)
			}
		}
	}
	return f.IsFilteredOutInRegions(regions, nil)
}

// skipFunctionNamespace filters on region only; namespaces carry no tags, so
// an include-tag filter drops every namespace.
func skipFunctionNamespace(f connection.GeneralDiscoveryFilters, ns *godo.FunctionsNamespace) bool {
	return f.IsFilteredOut(ns.Region, nil)
}

func skipMicroDroplet(f connection.GeneralDiscoveryFilters, md *godo.MicroVM) bool {
	return f.IsFilteredOut(md.Region, md.Tags)
}

// skipSpacesBucket filters on region only. DigitalOcean Spaces does not support
// bucket tagging, so a bucket carries no tags and an include-tag filter drops
// every bucket.
func skipSpacesBucket(f connection.GeneralDiscoveryFilters, region string) bool {
	return f.IsFilteredOut(region, nil)
}

// objectFilter combines the region and tag filters with the resolved project
// scope. Discovery and the MQL listers both build one with newObjectFilter and
// call the same method per object, so a filtered scan and a plain query keep
// returning the same resources once projects are part of the decision.
type objectFilter struct {
	general  connection.GeneralDiscoveryFilters
	projects *connection.ProjectScope
}

// newObjectFilter resolves the project filter, which costs API calls only when
// one is set. Its error must stop the listing: dropping it would report the
// whole account for a scan that asked for one project.
func newObjectFilter(conn *connection.DigitaloceanConnection) (objectFilter, error) {
	scope, err := conn.ProjectScope()
	if err != nil {
		return objectFilter{}, err
	}
	return objectFilter{general: conn.Filters.General, projects: scope}, nil
}

// The objects below that carry a project_id are matched on it. Kubernetes
// clusters and Spaces buckets carry none and are matched on their URN in the
// project assignments instead.

func (f objectFilter) skipDatabase(db *godo.Database) bool {
	return skipDatabase(f.general, db) || !f.projects.Admits(db.ProjectID, "")
}

func (f objectFilter) skipKubernetesCluster(c *godo.KubernetesCluster) bool {
	if c == nil {
		return false
	}
	return skipKubernetesCluster(f.general, c) || !f.projects.Admits("", resourceURN("kubernetes", c.ID))
}

func (f objectFilter) skipLoadBalancer(lb *godo.LoadBalancer) bool {
	return skipLoadBalancer(f.general, lb) || !f.projects.Admits(lb.ProjectID, "")
}

// skipFirewall: cloud firewalls are account-global and cannot be assigned to a
// project, so an include-project filter drops them.
func (f objectFilter) skipFirewall(fw *godo.Firewall) bool {
	return skipFirewall(f.general, fw) || !f.projects.Admits("", "")
}

func (f objectFilter) skipGradientaiAgent(a *godo.Agent) bool {
	return skipGradientaiAgent(f.general, a) || !f.projects.Admits(a.ProjectId, "")
}

func (f objectFilter) skipApp(app *godo.App) bool {
	return skipApp(f.general, app) || !f.projects.Admits(app.ProjectID, "")
}

// skipFunctionNamespace: namespaces cannot be assigned to a project, so an
// include-project filter drops them.
func (f objectFilter) skipFunctionNamespace(ns *godo.FunctionsNamespace) bool {
	return skipFunctionNamespace(f.general, ns) || !f.projects.Admits("", "")
}

// skipMicroDroplet: MicroDroplets cannot be assigned to a project, so an
// include-project filter drops them.
func (f objectFilter) skipMicroDroplet(md *godo.MicroVM) bool {
	return skipMicroDroplet(f.general, md) || !f.projects.Admits("", "")
}

// skipSpacesBucketRegion decides a whole region before its buckets are listed.
// Projects cannot be decided there, so they are checked per bucket by
// skipSpacesBucket.
func (f objectFilter) skipSpacesBucketRegion(region string) bool {
	return skipSpacesBucket(f.general, region)
}

func (f objectFilter) skipSpacesBucket(name string) bool {
	return !f.projects.Admits("", resourceURN("space", name))
}

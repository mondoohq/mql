// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"strings"

	"github.com/digitalocean/godo"
	"github.com/rs/zerolog/log"
)

// ProjectScope is the project filter resolved against the account: the IDs of
// the projects the filters name, and the URNs of the resources assigned to
// them.
//
// Both are needed because DigitalOcean reports a resource's project in one of
// two places. Databases, load balancers, apps and GradientAI agents carry a
// project_id. Droplets, Kubernetes clusters and Spaces buckets do not, and are
// only found in the project's assignment list ("do:kubernetes:<id>"). A filter
// that read only one of them would silently drop whole resource types.
//
// A nil *ProjectScope admits everything, so callers need not check whether a
// project filter was set.
type ProjectScope struct {
	include     map[string]struct{}
	exclude     map[string]struct{}
	includeURNs map[string]struct{}
	excludeURNs map[string]struct{}
}

// Admits reports whether a resource passes the project filters. projectID is
// the project the object itself reports, urn is the URN under which it appears
// in a project's assignments; pass "" for whichever the resource lacks.
//
// An exclusion beats an inclusion, matching the region and tag filters. A
// resource that cannot belong to a project (a cloud firewall, a functions
// namespace) passes "" for both: an include filter drops it, because it is in
// none of the listed projects, and an exclude filter leaves it alone.
func (s *ProjectScope) Admits(projectID, urn string) bool {
	if s == nil {
		return true
	}
	if inProject(s.exclude, s.excludeURNs, projectID, urn) {
		return false
	}
	if s.include == nil {
		return true
	}
	return inProject(s.include, s.includeURNs, projectID, urn)
}

func inProject(projects, urns map[string]struct{}, projectID, urn string) bool {
	if projectID != "" {
		if _, ok := projects[projectID]; ok {
			return true
		}
	}
	if urn != "" {
		if _, ok := urns[urn]; ok {
			return true
		}
	}
	return false
}

// ProjectScope resolves the project filters once per connection. It returns
// nil when no project filter is set, so an unfiltered scan makes no extra
// calls. With a filter set it lists the account's projects, then the
// assignments of only the projects the filters name.
//
// A failure is returned rather than swallowed: a scan asked for one project
// must not fall back to reporting the whole account.
func (c *DigitaloceanConnection) ProjectScope() (*ProjectScope, error) {
	c.projectScopeOnce.Do(func() {
		if !c.Filters.General.HasProjects() {
			return
		}
		ctx := context.Background()
		c.projectScope, c.projectScopeErr = ResolveProjectScope(ctx, c.Filters.General,
			func(ctx context.Context) ([]godo.Project, error) {
				return listAllPages(ctx, c.client.Projects.List)
			},
			func(ctx context.Context, projectID string) ([]string, error) {
				items, err := listAllPages(ctx, func(ctx context.Context, opt *godo.ListOptions) ([]godo.ProjectResource, *godo.Response, error) {
					return c.client.Projects.ListResources(ctx, projectID, opt)
				})
				if err != nil {
					return nil, err
				}
				urns := make([]string, 0, len(items))
				for _, item := range items {
					urns = append(urns, item.URN)
				}
				return urns, nil
			})
		if c.projectScopeErr != nil {
			c.projectScopeErr = fmt.Errorf("digitalocean: cannot apply the project filter: %w", c.projectScopeErr)
		}
	})
	return c.projectScope, c.projectScopeErr
}

// ResolveProjectScope matches the filter values against the account's
// projects and collects the assignments of the matched ones. The two listers
// are parameters so the matching can be tested without the API.
func ResolveProjectScope(
	ctx context.Context,
	f GeneralDiscoveryFilters,
	listProjects func(context.Context) ([]godo.Project, error),
	listURNs func(context.Context, string) ([]string, error),
) (*ProjectScope, error) {
	projects, err := listProjects(ctx)
	if err != nil {
		return nil, err
	}

	scope := &ProjectScope{}
	if len(f.Projects) > 0 {
		// Non-nil even when nothing matches: an include filter that names no
		// existing project admits nothing, it does not lift the filter.
		scope.include = matchProjects(projects, f.Projects, "projects")
		if scope.includeURNs, err = collectURNs(ctx, scope.include, listURNs); err != nil {
			return nil, err
		}
	}
	if len(f.ExcludeProjects) > 0 {
		scope.exclude = matchProjects(projects, f.ExcludeProjects, "exclude:projects")
		if scope.excludeURNs, err = collectURNs(ctx, scope.exclude, listURNs); err != nil {
			return nil, err
		}
	}
	return scope, nil
}

// matchProjects returns the IDs of the projects whose ID or name equals one of
// the filter values, case-insensitively. Project names are unique within a
// team, so a name selects exactly one project. A value that matches no project
// is logged, since a typo would otherwise narrow the scan to nothing without a
// word.
func matchProjects(projects []godo.Project, values []string, filterKey string) map[string]struct{} {
	ids := map[string]struct{}{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		matched := false
		for i := range projects {
			p := &projects[i]
			if strings.EqualFold(p.ID, value) || strings.EqualFold(p.Name, value) {
				ids[p.ID] = struct{}{}
				matched = true
			}
		}
		if !matched {
			log.Warn().Str("filter", filterKey).Str("project", value).
				Msg("digitalocean> no project matches the filter value")
		}
	}
	return ids
}

func collectURNs(ctx context.Context, projectIDs map[string]struct{}, listURNs func(context.Context, string) ([]string, error)) (map[string]struct{}, error) {
	urns := map[string]struct{}{}
	for id := range projectIDs {
		items, err := listURNs(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, urn := range items {
			if urn = strings.TrimSpace(urn); urn != "" {
				urns[urn] = struct{}{}
			}
		}
	}
	return urns, nil
}

// listAllPages follows godo's page links to the end. It refuses a cursor that
// does not move forward, which would otherwise loop forever.
func listAllPages[T any](ctx context.Context, list func(context.Context, *godo.ListOptions) ([]T, *godo.Response, error)) ([]T, error) {
	// godo pages are 1-indexed; starting at 1 keeps the guard below meaningful
	// from the first response.
	opt := &godo.ListOptions{Page: 1, PerPage: 200}
	var all []T
	for {
		page, resp, err := list(ctx, opt)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if resp == nil || resp.Links == nil || resp.Links.IsLastPage() {
			return all, nil
		}
		current, err := resp.Links.CurrentPage()
		if err != nil {
			return nil, err
		}
		if current+1 <= opt.Page {
			return nil, fmt.Errorf("digitalocean: pagination did not advance past page %d", opt.Page)
		}
		opt.Page = current + 1
	}
}

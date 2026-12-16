// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/circleci/connection"
)

// newMqlCircleciOrganization maps a single API collaboration to its MQL
// organization resource.
func newMqlCircleciOrganization(runtime *plugin.Runtime, o connection.Collaboration) (plugin.Resource, error) {
	return CreateResource(runtime, "circleci.organization", map[string]*llx.RawData{
		"__id":    llx.StringData(o.ID),
		"id":      llx.StringData(o.ID),
		"name":    llx.StringData(o.Name),
		"slug":    llx.StringData(o.OrgSlug()),
		"vcsType": llx.StringData(o.VcsType),
	})
}

// initCircleciOrganization resolves an organization by its id on demand, for
// typed references (e.g. circleci.project.organization) that only carry the
// id. CircleCI API v2 has no get-organization-by-id endpoint, so the lookup
// walks the current token's visible organizations and matches by id.
func initCircleciOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// fast path: the caller already provided a fully populated resource
	if len(args) > 2 {
		return args, nil, nil
	}

	idArg, ok := args["id"]
	if !ok {
		return nil, nil, fmt.Errorf("circleci.organization requires an id argument")
	}
	id, ok := idArg.Value.(string)
	if !ok || id == "" {
		return nil, nil, fmt.Errorf("circleci.organization requires a valid id")
	}

	conn := runtime.Connection.(*connection.CircleciConnection)
	orgs, err := conn.Client().Collaborations(context.Background())
	if err != nil {
		return nil, nil, err
	}
	for _, o := range orgs {
		if o.ID == id {
			res, err := newMqlCircleciOrganization(runtime, o)
			if err != nil {
				return nil, nil, err
			}
			return args, res, nil
		}
	}
	return nil, nil, fmt.Errorf("circleci.organization with id %q not found", id)
}

// projects lists the projects of this organization that CircleCI reports.
// CircleCI API v2 has no list-projects endpoint, so two sources are joined:
// the organization's pipelines (the only org-scoped listing that carries a
// project_slug, limited by CircleCI to the 250 most recently built projects
// the token's user follows) and the project names of CircleCI Insights.
func (o *mqlCircleciOrganization) projects() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.CircleciConnection)
	client := conn.Client()
	ctx := context.Background()

	orgSlug := o.Slug.Data
	if orgSlug == "" {
		return nil, fmt.Errorf("circleci.organization %q has no slug to list its projects by", o.Id.Data)
	}

	var slugs projectSlugs
	pageToken := ""
	var walker pageWalker
	for {
		resp, err := client.ListPipelines(ctx, orgSlug, pageToken)
		if err != nil {
			return nil, err
		}
		for _, p := range resp.Items {
			slugs.add(p.ProjectSlug)
		}
		next, done, err := walker.next(resp.NextPageToken)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		pageToken = next
	}
	fromPipelines := len(slugs.list)

	if insightsNameIsProjectSlug(o.VcsType.Data) {
		names, err := client.ListOrgProjectNames(ctx, orgSlug)
		switch {
		case err == nil:
			for _, name := range names {
				if name != "" {
					slugs.add(orgSlug + "/" + name)
				}
			}
		case connection.IsForbidden(err) || connection.IsNotFound(err):
			// Insights are the second source. A token that may not read
			// them, or an organization without them, keeps the projects
			// its pipelines named.
			log.Debug().Err(err).Str("org", orgSlug).Msg("circleci> insights are not readable; projects come from pipelines only")
		default:
			return nil, err
		}
	}
	log.Debug().Int("fromPipelines", fromPipelines).Int("projects", len(slugs.list)).Str("org", orgSlug).Msg("circleci> projects discovered")

	all := make([]any, 0, len(slugs.list))
	for _, slug := range slugs.list {
		p, err := client.GetProject(ctx, slug)
		if err != nil {
			if connection.IsNotFound(err) {
				// Pipelines and insights outlive their project: a deleted
				// or renamed project is still named there.
				log.Debug().Str("project", slug).Msg("circleci> project no longer exists; skipping")
				continue
			}
			return nil, err
		}
		res, err := newMqlCircleciProject(o.MqlRuntime, p, o)
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// projectSlugs collects project slugs in the order they were first seen.
type projectSlugs struct {
	seen map[string]struct{}
	list []string
}

func (s *projectSlugs) add(slug string) {
	if slug == "" {
		return
	}
	if _, ok := s.seen[slug]; ok {
		return
	}
	if s.seen == nil {
		s.seen = map[string]struct{}{}
	}
	s.seen[slug] = struct{}{}
	s.list = append(s.list, slug)
}

// insightsNameIsProjectSlug reports whether a project name from CircleCI
// Insights is the last segment of the project's slug. That holds for GitHub
// OAuth and Bitbucket organizations ("gh/<org>/<repo>"). An organization
// that uses the GitHub App or GitLab addresses a project by its ID, which a
// name does not give.
func insightsNameIsProjectSlug(vcsType string) bool {
	switch connection.VcsSlugPrefix(vcsType) {
	case "gh", "bb":
		return true
	default:
		return false
	}
}

// contexts lists every context owned by this organization.
func (o *mqlCircleciOrganization) contexts() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.CircleciConnection)
	client := conn.Client()

	var all []any
	pageToken := ""
	var walker pageWalker
	for {
		resp, err := client.ListContexts(context.Background(), o.Id.Data, pageToken)
		if err != nil {
			return nil, err
		}
		for _, c := range resp.Items {
			res, err := newMqlCircleciContext(o.MqlRuntime, c, o)
			if err != nil {
				return nil, err
			}
			all = append(all, res)
		}
		next, done, err := walker.next(resp.NextPageToken)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		pageToken = next
	}
	return all, nil
}

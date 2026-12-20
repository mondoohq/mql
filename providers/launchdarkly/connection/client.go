// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"

	ldapi "github.com/launchdarkly/api-client-go/v27"
)

const (
	// pageSize is the page size of every paginated listing. 100 is the
	// largest page the teams endpoints accept.
	pageSize = 100

	// auditLogPageSize is the largest page the audit log endpoint returns.
	auditLogPageSize = 20
)

// maxPages stops a listing whose pages never end, for example a server that
// ignores the offset. A variable so tests can lower it.
var maxPages = 10000

// errTooManyPages is returned when a listing does not end within maxPages.
var errTooManyPages = errors.New("the LaunchDarkly listing did not end within the page limit")

// page is one page of an offset-paginated listing: its items, the total the
// server reported (nil when it reported none) and the response.
type page[T any] struct {
	items []T
	total *int32
	resp  *http.Response
}

// Role actions a listing needs (https://launchdarkly.com/docs/home/account/role-actions).
// LaunchDarkly has view actions only for some resources; a listing of
// members, custom roles, access tokens, webhooks, Relay Proxy configurations
// or the audit log names none.
const (
	actionViewProject     = "viewProject"
	actionViewTeam        = "viewTeam"
	actionViewIPAllowlist = "viewIpAllowlist"
)

// paginate walks an offset-paginated listing to its end. When the server
// reports a total, the walk continues until that many items are read, so a
// page the server answers short (some endpoints cap the page below the
// requested limit) does not end it early. Without a total, a short page is
// the last one. An empty page always ends the walk. action names the role
// action the listing needs, empty when it needs none.
func paginate[T any](action string, fetch func(offset int64) (page[T], error)) ([]T, error) {
	var all []T
	var offset int64
	for range maxPages {
		p, err := fetch(offset)
		if err != nil {
			return nil, Classify(err, p.resp, action)
		}
		all = append(all, p.items...)
		offset += int64(len(p.items))
		if len(p.items) == 0 {
			return all, nil
		}
		if p.total != nil {
			if offset >= int64(*p.total) {
				return all, nil
			}
			continue
		}
		if len(p.items) < pageSize {
			return all, nil
		}
	}
	return nil, errTooManyPages
}

// ListMembers returns every member of the account.
func (c *LaunchdarklyConnection) ListMembers(ctx context.Context) ([]ldapi.Member, error) {
	return paginate("", func(offset int64) (page[ldapi.Member], error) {
		res, resp, err := c.client.AccountMembersApi.GetMembers(ctx).
			Limit(pageSize).Offset(offset).Expand("customRoles,roleAttributes").Execute()
		if err != nil || res == nil {
			return page[ldapi.Member]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.Member]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListTeams returns every team of the account, with its role attributes and
// the first page of its custom roles and maintainers. A team whose roles or
// maintainers report a total above the items answered needs
// ListTeamRoles or ListTeamMaintainers for the rest.
func (c *LaunchdarklyConnection) ListTeams(ctx context.Context) ([]ldapi.Team, error) {
	return paginate(actionViewTeam, func(offset int64) (page[ldapi.Team], error) {
		res, resp, err := c.client.TeamsApi.GetTeams(ctx).
			Limit(pageSize).Offset(offset).Expand("roleAttributes,roles,maintainers").Execute()
		if err != nil || res == nil {
			return page[ldapi.Team]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.Team]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListTeamMaintainers returns the maintainers of the team with the given key.
func (c *LaunchdarklyConnection) ListTeamMaintainers(ctx context.Context, teamKey string) ([]ldapi.MemberSummary, error) {
	return paginate(actionViewTeam, func(offset int64) (page[ldapi.MemberSummary], error) {
		res, resp, err := c.client.TeamsApi.GetTeamMaintainers(ctx, teamKey).
			Limit(pageSize).Offset(offset).Execute()
		if err != nil || res == nil {
			return page[ldapi.MemberSummary]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.MemberSummary]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListTeamRoles returns the custom roles assigned to the team with the given
// key.
func (c *LaunchdarklyConnection) ListTeamRoles(ctx context.Context, teamKey string) ([]ldapi.TeamCustomRole, error) {
	return paginate(actionViewTeam, func(offset int64) (page[ldapi.TeamCustomRole], error) {
		res, resp, err := c.client.TeamsApi.GetTeamRoles(ctx, teamKey).
			Limit(pageSize).Offset(offset).Execute()
		if err != nil || res == nil {
			return page[ldapi.TeamCustomRole]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.TeamCustomRole]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListCustomRoles returns every custom role of the account.
func (c *LaunchdarklyConnection) ListCustomRoles(ctx context.Context) ([]ldapi.CustomRole, error) {
	return paginate("", func(offset int64) (page[ldapi.CustomRole], error) {
		res, resp, err := c.client.CustomRolesApi.GetCustomRoles(ctx).
			Limit(pageSize).Offset(offset).Execute()
		if err != nil || res == nil {
			return page[ldapi.CustomRole]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.CustomRole]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListAccessTokens returns the access tokens the scanning token may see. With
// showAll, a token with the Admin role also sees the personal tokens of every
// member; other tokens are answered as without it.
func (c *LaunchdarklyConnection) ListAccessTokens(ctx context.Context) ([]ldapi.Token, error) {
	return paginate("", func(offset int64) (page[ldapi.Token], error) {
		res, resp, err := c.client.AccessTokensApi.GetTokens(ctx).
			ShowAll(true).Limit(pageSize).Offset(offset).Execute()
		if err != nil || res == nil {
			return page[ldapi.Token]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.Token]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListProjects returns every project of the account.
func (c *LaunchdarklyConnection) ListProjects(ctx context.Context) ([]ldapi.Project, error) {
	return paginate(actionViewProject, func(offset int64) (page[ldapi.Project], error) {
		res, resp, err := c.client.ProjectsApi.GetProjects(ctx).
			Limit(pageSize).Offset(offset).Execute()
		if err != nil || res == nil {
			return page[ldapi.Project]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.Project]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListEnvironments returns the environments of the project with the given
// key.
func (c *LaunchdarklyConnection) ListEnvironments(ctx context.Context, projectKey string) ([]ldapi.Environment, error) {
	return paginate(actionViewProject, func(offset int64) (page[ldapi.Environment], error) {
		res, resp, err := c.client.EnvironmentsApi.GetEnvironmentsByProject(ctx, projectKey).
			Limit(pageSize).Offset(offset).Execute()
		if err != nil || res == nil {
			return page[ldapi.Environment]{resp: resp}, nilResponse(err)
		}
		return page[ldapi.Environment]{items: res.Items, total: res.TotalCount, resp: resp}, nil
	})
}

// ListFeatureFlags returns the summaries of every flag of the project with
// the given key, archived flags included. The listing answers only flags that
// are not archived unless it is filtered to archived ones, so it takes two
// walks.
func (c *LaunchdarklyConnection) ListFeatureFlags(ctx context.Context, projectKey string) ([]ldapi.FeatureFlag, error) {
	walk := func(filter string) ([]ldapi.FeatureFlag, error) {
		return paginate(actionViewProject, func(offset int64) (page[ldapi.FeatureFlag], error) {
			req := c.client.FeatureFlagsApi.GetFeatureFlags(ctx, projectKey).
				Summary(true).Limit(pageSize).Offset(offset)
			if filter != "" {
				req = req.Filter(filter)
			}
			res, resp, err := req.Execute()
			if err != nil || res == nil {
				return page[ldapi.FeatureFlag]{resp: resp}, nilResponse(err)
			}
			return page[ldapi.FeatureFlag]{items: res.Items, total: res.TotalCount, resp: resp}, nil
		})
	}
	flags, err := walk("")
	if err != nil {
		return nil, err
	}
	archived, err := walk("state:archived")
	if err != nil {
		return nil, err
	}
	// A flag is listed once even if a server answers it in both walks.
	seen := make(map[string]struct{}, len(flags))
	for _, f := range flags {
		seen[f.Key] = struct{}{}
	}
	for _, f := range archived {
		if _, ok := seen[f.Key]; !ok {
			flags = append(flags, f)
		}
	}
	return flags, nil
}

// ListWebhooks returns every webhook of the account. The endpoint is not
// paginated.
func (c *LaunchdarklyConnection) ListWebhooks(ctx context.Context) ([]ldapi.Webhook, error) {
	res, resp, err := c.client.WebhooksApi.GetAllWebhooks(ctx).Execute()
	if err != nil {
		return nil, Classify(err, resp, "")
	}
	if res == nil {
		return nil, nil
	}
	return res.Items, nil
}

// ListRelayProxyConfigurations returns every Relay Proxy configuration of the
// account. The endpoint is not paginated.
func (c *LaunchdarklyConnection) ListRelayProxyConfigurations(ctx context.Context) ([]ldapi.RelayAutoConfigRep, error) {
	res, resp, err := c.client.RelayProxyConfigurationsApi.GetRelayProxyConfigs(ctx).Execute()
	if err != nil {
		return nil, Classify(err, resp, "")
	}
	if res == nil {
		return nil, nil
	}
	return res.Items, nil
}

// IPAllowlist is the account's IP allowlist with every entry.
type IPAllowlist struct {
	SessionAllowlistEnabled  bool
	APITokenAllowlistEnabled bool
	Entries                  []ldapi.IpAllowlistEntryResponse
}

// GetIPAllowlist returns the account's IP allowlist settings and entries.
func (c *LaunchdarklyConnection) GetIPAllowlist(ctx context.Context) (*IPAllowlist, error) {
	var out *IPAllowlist
	entries, err := paginate(actionViewIPAllowlist, func(offset int64) (page[ldapi.IpAllowlistEntryResponse], error) {
		if offset > math.MaxInt32 {
			return page[ldapi.IpAllowlistEntryResponse]{}, errors.New("the LaunchDarkly IP allowlist is larger than its API can page through")
		}
		res, resp, err := c.client.IPAllowlistBetaApi.GetIpAllowlist(ctx).
			Limit(pageSize).Offset(int32(offset)).Execute()
		if err != nil || res == nil {
			return page[ldapi.IpAllowlistEntryResponse]{resp: resp}, nilResponse(err)
		}
		if out == nil {
			out = &IPAllowlist{
				SessionAllowlistEnabled:  res.SessionAllowlistEnabled,
				APITokenAllowlistEnabled: res.ApiTokenAllowlistEnabled,
			}
		}
		return page[ldapi.IpAllowlistEntryResponse]{items: res.Entries, total: res.TotalCount, resp: resp}, nil
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errors.New("LaunchDarkly returned no IP allowlist")
	}
	out.Entries = entries
	return out, nil
}

// ListAuditLog returns the audit log entries after the given time, Unix
// epoch milliseconds, newest first and at most limit of them. truncated is
// true when the window holds more entries than limit. Pages are followed
// through the `before` parameter of each page's next link.
func (c *LaunchdarklyConnection) ListAuditLog(ctx context.Context, after int64, limit int) (entries []ldapi.AuditLogEntryListingRep, truncated bool, err error) {
	var all []ldapi.AuditLogEntryListingRep
	var before int64
	for range maxPages {
		req := c.client.AuditLogApi.GetAuditLogEntries(ctx).After(after).Limit(auditLogPageSize)
		if before != 0 {
			req = req.Before(before)
		}
		res, resp, err := req.Execute()
		if err != nil {
			return nil, false, Classify(err, resp, "")
		}
		if res == nil {
			return all, false, nil
		}
		for _, e := range res.Items {
			if len(all) >= limit {
				return all, true, nil
			}
			all = append(all, e)
		}
		next, ok := nextBefore(res.Links)
		if !ok || len(res.Items) == 0 || (before != 0 && next >= before) {
			return all, false, nil
		}
		before = next
	}
	return nil, false, errTooManyPages
}

// nextBefore reads the `before` parameter of a page's next link.
func nextBefore(links map[string]ldapi.Link) (int64, bool) {
	next, ok := links["next"]
	if !ok || next.Href == nil || *next.Href == "" {
		return 0, false
	}
	u, err := url.Parse(*next.Href)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(u.Query().Get("before"), 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

// nilResponse turns a call that returned neither an error nor a body into an
// error, so a listing never silently ends early.
func nilResponse(err error) error {
	if err != nil {
		return err
	}
	return errors.New("LaunchDarkly returned an empty response")
}

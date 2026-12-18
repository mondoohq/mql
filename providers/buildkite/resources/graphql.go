// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"go.mondoo.com/mql/providers/buildkite/connection"
)

// GraphQL queries for the settings and lists the REST API does not expose.
// Every paginated list is aliased `list` under `organization`, so one decoder
// walks them all.

const orgSettingsQuery = `query OrgSettings($slug: ID!) {
  organization(slug: $slug) {
    public
    membersRequireTwoFactorAuthentication
    allowedApiIpAddresses
    revokeInactiveTokensAfter
    sso { isEnabled }
  }
}`

const ssoProviderFields = `uuid type state createdAt emailDomain emailDomainVerifiedAt sessionDurationInHours pinSessionToIpAddress enabledAt disabledAt`

var ssoProvidersQuery = `query SSOProviders($slug: ID!, $cursor: String) {
  organization(slug: $slug) {
    list: ssoProviders(first: 100, after: $cursor) {
      pageInfo { hasNextPage endCursor }
      edges { node {
        ... on SSOProviderSAML { ` + ssoProviderFields + ` }
        ... on SSOProviderGoogleGSuite { ` + ssoProviderFields + ` }
        ... on SSOProviderGitHubApp { ` + ssoProviderFields + ` }
      } }
    }
  }
}`

const membersQuery = `query Members($slug: ID!, $cursor: String) {
  organization(slug: $slug) {
    list: members(first: 100, after: $cursor) {
      pageInfo { hasNextPage endCursor }
      edges { node {
        uuid role createdAt lastSeenAt
        sso { mode }
        security { twoFactorEnabled passwordProtected }
        user { uuid name email }
      } }
    }
  }
}`

// The organization's agentTokens connection takes no cursor, so it is read in
// one page of the largest size the API accepts.
const agentTokensQuery = `query AgentTokens($slug: ID!) {
  organization(slug: $slug) {
    list: agentTokens(first: 500) {
      pageInfo { hasNextPage endCursor }
      edges { node { uuid description public createdAt revokedAt revokedReason } }
    }
  }
}`

// agentPlacementsQuery reads only the cluster and queue of each connected
// agent; the REST agent list carries everything else.
const agentPlacementsQuery = `query AgentPlacements($slug: ID!, $cursor: String) {
  organization(slug: $slug) {
    list: agents(first: 100, after: $cursor) {
      pageInfo { hasNextPage endCursor }
      edges { node { uuid clusterQueue { uuid cluster { uuid } } } }
    }
  }
}`

const apiAccessTokensQuery = `query APIAccessTokens($slug: ID!, $cursor: String) {
  organization(slug: $slug) {
    list: apiAccessTokens(first: 100, after: $cursor) {
      pageInfo { hasNextPage endCursor }
      edges { node {
        uuid description scopes expiresAt createdAt lastAccessedAt ipAddress
        owner { uuid }
      } }
    }
  }
}`

const rulesQuery = `query Rules($slug: ID!, $cursor: String) {
  organization(slug: $slug) {
    list: rules(first: 100, after: $cursor) {
      pageInfo { hasNextPage endCursor }
      edges { node {
        uuid type description document effect action sourceType targetType
        source { ... on Pipeline { uuid } }
        target { ... on Pipeline { uuid } }
      } }
    }
  }
}`

type gqlPageInfo struct {
	HasNextPage bool    `json:"hasNextPage"`
	EndCursor   *string `json:"endCursor"`
}

type gqlList[T any] struct {
	Organization *struct {
		List *struct {
			PageInfo gqlPageInfo `json:"pageInfo"`
			Edges    []struct {
				Node *T `json:"node"`
			} `json:"edges"`
		} `json:"list"`
	} `json:"organization"`
}

// maxGraphQLPages bounds a cursor walk against a server that keeps returning
// the same cursor.
const maxGraphQLPages = 10000

// graphQLList walks every page of an organization connection aliased `list`.
// A null organization is an error: the slug is wrong or the token cannot see
// it. A null list is the empty list.
func graphQLList[T any](ctx context.Context, conn *connection.BuildkiteConnection, query string) ([]*T, error) {
	var res []*T
	var cursor *string
	for range maxGraphQLPages {
		vars := map[string]any{"slug": conn.Organization()}
		if cursor != nil {
			vars["cursor"] = *cursor
		}
		var out gqlList[T]
		if err := conn.GraphQL(ctx, query, vars, &out); err != nil {
			return nil, err
		}
		if out.Organization == nil {
			return nil, fmt.Errorf("buildkite organization %q not found or not accessible", conn.Organization())
		}
		if out.Organization.List == nil {
			return res, nil
		}
		for _, e := range out.Organization.List.Edges {
			if e.Node != nil {
				res = append(res, e.Node)
			}
		}
		pi := out.Organization.List.PageInfo
		if !pi.HasNextPage || pi.EndCursor == nil || (cursor != nil && *pi.EndCursor == *cursor) {
			return res, nil
		}
		cursor = pi.EndCursor
	}
	return nil, fmt.Errorf("buildkite GraphQL: more than %d pages", maxGraphQLPages)
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/url"
	"strconv"

	"github.com/rs/zerolog/log"
)

// The AI Governance Policy API governs Docker Sandboxes. It lives on the
// Docker Hub API host under /v2 and takes the same bearer token.
// Spec: https://github.com/docker/docs/blob/093ee5b6fdaa0b986c53d67fcd24ba254d6459cb/content/reference/api/ai-governance/api.yaml
// Reference: https://docs.docker.com/reference/api/ai-governance/latest/

// GovernanceScope lists the teams a policy applies to. No teams means the
// policy applies to the whole organization.
type GovernanceScope struct {
	Teams []string `json:"teams"`
}

// GovernancePolicySummary is one entry of the policy list.
type GovernancePolicySummary struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Org       string          `json:"org"`
	Scope     GovernanceScope `json:"scope"`
	CreatedAt Time            `json:"created_at"`
	UpdatedAt Time            `json:"updated_at"`
	// Type is allowlist_v0 (network, HTTP and filesystem rules) or cedar_v1
	// (Cedar policies, used for MCP).
	Type string `json:"type"`
}

// GovernancePolicy is a full policy. Exactly one of AllowlistV0 and CedarV1
// is present; AllowlistV0 is absent too while the policy has no rules.
type GovernancePolicy struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Org         string                 `json:"org"`
	Scope       GovernanceScope        `json:"scope"`
	CreatedAt   Time                   `json:"created_at"`
	UpdatedAt   Time                   `json:"updated_at"`
	AllowlistV0 *GovernanceAllowlistV0 `json:"allowlist_v0"`
	CedarV1     *GovernanceCedarV1     `json:"cedar_v1"`
}

// GovernanceAllowlistV0 is the rule set of an allowlist policy. Domain is
// network or filesystem, derived from the rule actions, and empty when the
// rule set is.
type GovernanceAllowlistV0 struct {
	Domain string           `json:"domain"`
	Rules  []GovernanceRule `json:"rules"`
}

// GovernanceCedarV1 is a policy written in the Cedar language.
type GovernanceCedarV1 struct {
	Text      string `json:"text"`
	SchemaURL string `json:"schema_url"`
}

// GovernanceRule is one allow or deny rule. A network or filesystem rule
// carries Resources, an HTTP rule carries HTTPResources.
type GovernanceRule struct {
	ID            string                   `json:"id"`
	Name          string                   `json:"name"`
	Actions       []string                 `json:"actions"`
	Resources     []string                 `json:"resources"`
	HTTPResources []GovernanceHTTPResource `json:"http_resources"`
	Decision      string                   `json:"decision"`
}

type GovernanceHTTPResource struct {
	Host  string               `json:"host"`
	Port  *int64               `json:"port"`
	Path  string               `json:"path"`
	Query *GovernanceHTTPQuery `json:"query"`
}

type GovernanceHTTPQuery struct {
	Parameters []GovernanceHTTPQueryParameter `json:"parameters"`
}

type GovernanceHTTPQueryParameter struct {
	Name         string `json:"name"`
	ValuePattern string `json:"value_pattern"`
}

func governancePoliciesPath(org string) string {
	return "/v2/orgs/" + esc(org) + "/governance/policies"
}

// ListGovernancePolicies walks the cursor-paginated policy list.
func (c *DockercloudConnection) ListGovernancePolicies(ctx context.Context, org string) ([]GovernancePolicySummary, error) {
	path := governancePoliciesPath(org)
	var res []GovernancePolicySummary
	token := ""
	seen := map[string]bool{}
	for i := 0; ; i++ {
		if i == maxPages {
			log.Warn().Str("path", path).Int("pages", maxPages).Int("results", len(res)).
				Msg("dockercloud> stopped paging at the page limit, the list is incomplete")
			break
		}
		q := url.Values{}
		q.Set("page_size", strconv.Itoa(pageSize))
		if token != "" {
			q.Set("page_token", token)
		}
		var page struct {
			Data          []GovernancePolicySummary `json:"data"`
			NextPageToken *string                   `json:"next_page_token"`
		}
		if err := c.Get(ctx, path, q, &page); err != nil {
			return nil, err
		}
		res = append(res, page.Data...)
		if page.NextPageToken == nil || *page.NextPageToken == "" || seen[*page.NextPageToken] {
			break
		}
		seen[*page.NextPageToken] = true
		token = *page.NextPageToken
	}
	return res, nil
}

// GetGovernancePolicy reads one policy with its rules.
func (c *DockercloudConnection) GetGovernancePolicy(ctx context.Context, org, id string) (*GovernancePolicy, error) {
	var out GovernancePolicy
	if err := c.Get(ctx, governancePoliciesPath(org)+"/"+esc(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

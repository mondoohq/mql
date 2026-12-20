// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/url"
	"strconv"

	"github.com/rs/zerolog/log"
)

// The Docker Sandboxes API (v0, experimental) answers for the account the
// bearer token belongs to: its Cloud sandboxes and its personal policies.
// Spec: https://github.com/docker/docs/blob/093ee5b6fdaa0b986c53d67fcd24ba254d6459cb/content/reference/api/sandboxes/openapi.yaml
// Reference: https://docs.docker.com/reference/api/sandboxes/latest/

// Sandbox is one entry of the sandbox list (SandboxSummary).
type Sandbox struct {
	ID          string           `json:"id"`
	DisplayName string           `json:"display_name"`
	Status      string           `json:"status"`
	ImageRef    string           `json:"image_ref"`
	Kits        []SandboxKit     `json:"kits"`
	Bindings    *SandboxBindings `json:"bindings"`
	CreatedAt   Time             `json:"created_at"`
	OnTimeout   string           `json:"on_timeout"`
}

// SandboxKit is a kit the sandbox was created with. The kit arguments are
// not decoded: they are recorded values that may carry secrets.
type SandboxKit struct {
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
}

// SandboxBindings says how the credentials and volumes the kits declare were
// answered.
type SandboxBindings struct {
	Credentials []SandboxCredentialBinding `json:"credentials"`
	Volumes     []SandboxVolumeBinding     `json:"volumes"`
}

type SandboxCredentialBinding struct {
	Service    string `json:"service"`
	SecretID   string `json:"secret_id"`
	Outcome    string `json:"outcome"`
	DeclaredBy string `json:"declared_by"`
}

type SandboxVolumeBinding struct {
	Path       string `json:"path"`
	VolumeID   string `json:"volume_id"`
	Outcome    string `json:"outcome"`
	DeclaredBy string `json:"declared_by"`
}

// SandboxNetworkPolicy is the effective network policy of a sandbox. The
// exact policy expression is not decoded.
type SandboxNetworkPolicy struct {
	Effective struct {
		Mode          string              `json:"mode"`
		AllowNetworks []NetworkPolicyRule `json:"allow_networks"`
		DenyNetworks  []NetworkPolicyRule `json:"deny_networks"`
	} `json:"effective"`
}

// NetworkPolicyRule is one destination of an effective network policy and
// the policy layer it comes from (org, owner, kit, attached, gateway,
// default).
type NetworkPolicyRule struct {
	Network string `json:"network"`
	Layer   string `json:"layer"`
}

// PersonalPolicy is a policy of the account (PolicySummary).
type PersonalPolicy struct {
	ID          string       `json:"id"`
	DisplayName string       `json:"display_name"`
	Description string       `json:"description"`
	AppliesTo   string       `json:"applies_to"`
	Enabled     bool         `json:"enabled"`
	ManagedBy   string       `json:"managed_by"`
	BuiltIn     bool         `json:"built_in"`
	Approval    string       `json:"approval"`
	Rules       []PolicyRule `json:"rules"`
	CreatedAt   Time         `json:"created_at"`
	UpdatedAt   Time         `json:"updated_at"`
}

type PolicyRule struct {
	ID              string             `json:"id"`
	DisplayName     string             `json:"display_name"`
	Decision        string             `json:"decision"`
	Actions         []string           `json:"actions"`
	Targets         []string           `json:"targets"`
	HTTPTargets     []PolicyHTTPTarget `json:"http_targets"`
	ExcludedTargets []string           `json:"excluded_targets"`
}

type PolicyHTTPTarget struct {
	Host            string                         `json:"host"`
	Port            *int64                         `json:"port"`
	Path            string                         `json:"path"`
	QueryParameters []GovernanceHTTPQueryParameter `json:"query_parameters"`
}

// sandboxPageSize is the largest page listSandboxes accepts.
const sandboxPageSize = 100

// ListSandboxes walks the cursor-paginated sandbox list of the account.
func (c *DockercloudConnection) ListSandboxes(ctx context.Context) ([]Sandbox, error) {
	const path = "/v0/sandboxes"
	var res []Sandbox
	cursor := ""
	seen := map[string]bool{}
	for i := 0; ; i++ {
		if i == maxPages {
			log.Warn().Str("path", path).Int("pages", maxPages).Int("results", len(res)).
				Msg("dockercloud> stopped paging at the page limit, the list is incomplete")
			break
		}
		q := url.Values{}
		q.Set("limit", strconv.Itoa(sandboxPageSize))
		if cursor != "" {
			q.Set("page_cursor", cursor)
		}
		var page struct {
			Sandboxes      []Sandbox `json:"sandboxes"`
			NextPageCursor string    `json:"next_page_cursor"`
		}
		if err := c.GetSandboxes(ctx, path, q, &page); err != nil {
			return nil, err
		}
		res = append(res, page.Sandboxes...)
		if page.NextPageCursor == "" || seen[page.NextPageCursor] {
			break
		}
		seen[page.NextPageCursor] = true
		cursor = page.NextPageCursor
	}
	return res, nil
}

// GetSandboxNetworkPolicy reads the network policy that governs a sandbox.
func (c *DockercloudConnection) GetSandboxNetworkPolicy(ctx context.Context, id string) (*SandboxNetworkPolicy, error) {
	var out SandboxNetworkPolicy
	if err := c.GetSandboxes(ctx, "/v0/sandboxes/"+esc(id)+"/network-policy", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPersonalPolicies lists every personal policy of the account. The list
// is not paginated, and the API refuses paging parameters.
func (c *DockercloudConnection) ListPersonalPolicies(ctx context.Context) ([]PersonalPolicy, error) {
	var out struct {
		Policies []PersonalPolicy `json:"policies"`
	}
	if err := c.GetSandboxes(ctx, "/v0/policies", nil, &out); err != nil {
		return nil, err
	}
	return out.Policies, nil
}

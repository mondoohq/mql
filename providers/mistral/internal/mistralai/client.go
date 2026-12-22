// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mistralai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	DefaultBaseURL   = "https://api.mistral.ai"
	maxErrorBodySize = 64 << 10
	defaultPageSize  = 100
)

type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

type ClientOption func(*Client)

func WithBaseURL(url string) ClientOption {
	return func(c *Client) {
		c.baseURL = url
	}
}

func NewClient(token string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL: DefaultBaseURL,
		token:   token,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *Client) request(ctx context.Context, method, endpoint string, result any) error {
	u, err := url.Parse(c.baseURL + endpoint)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodySize))
		var apiErr APIError
		if err := json.Unmarshal(bodyBytes, &apiErr); err != nil {
			return &APIError{
				Message:    fmt.Sprintf("request failed (status: %d): %s", resp.StatusCode, string(bodyBytes)),
				StatusCode: resp.StatusCode,
			}
		}
		apiErr.StatusCode = resp.StatusCode
		return &apiErr
	}

	if result != nil {
		if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
			return fmt.Errorf("failed to decode response: %w", err)
		}
	}

	return nil
}

func (c *Client) ListModels(ctx context.Context) (*ModelList, error) {
	var models ModelList
	if err := c.request(ctx, http.MethodGet, "/v1/models", &models); err != nil {
		return nil, err
	}
	return &models, nil
}

func (c *Client) GetModel(ctx context.Context, modelID string) (*Model, error) {
	var model Model
	if err := c.request(ctx, http.MethodGet, "/v1/models/"+url.PathEscape(modelID), &model); err != nil {
		return nil, err
	}
	return &model, nil
}

// pagedList is the envelope every offset-paginated Mistral list endpoint
// returns. Total and HasMore are pointers so a missing field ("null" or
// absent) is distinguishable from a real zero/false.
type pagedList[T any] struct {
	Data    []T    `json:"data"`
	Object  string `json:"object"`
	Total   *int   `json:"total"`
	HasMore *bool  `json:"has_more"`
}

// listPaged walks every page of an offset-paginated endpoint and returns the
// concatenated results. Termination prefers the strongest signal the API
// actually provides, so it stays correct whether or not a given endpoint
// returns has_more/total, and even if the server caps page_size below what we
// request:
//  1. an empty page means there is nothing left;
//  2. an explicit has_more:false means the server says it is done;
//  3. otherwise, if a total is reported, stop once we have collected it;
//  4. with no pagination metadata at all, a short page is the last page.
func listPaged[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var all []T
	for page := 0; ; page++ {
		var resp pagedList[T]
		endpoint := fmt.Sprintf("%s?page=%d&page_size=%d", path, page, defaultPageSize)
		if err := c.request(ctx, http.MethodGet, endpoint, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Data...)

		switch {
		case len(resp.Data) == 0:
			return all, nil
		case resp.HasMore != nil:
			if !*resp.HasMore {
				return all, nil
			}
		case resp.Total != nil:
			if len(all) >= *resp.Total {
				return all, nil
			}
		case len(resp.Data) < defaultPageSize:
			return all, nil
		}
	}
}

func (c *Client) ListFineTuningJobs(ctx context.Context) ([]FineTuningJob, error) {
	return listPaged[FineTuningJob](ctx, c, "/v1/fine_tuning/jobs")
}

func (c *Client) ListFiles(ctx context.Context) ([]File, error) {
	return listPaged[File](ctx, c, "/v1/files")
}

func (c *Client) ListBatchJobs(ctx context.Context) ([]BatchJob, error) {
	return listPaged[BatchJob](ctx, c, "/v1/batch/jobs")
}

// ListConnectors walks every page of GET /v1/connectors. That endpoint uses
// keyset pagination rather than the offset envelope the older list endpoints
// return: it reports the next cursor under pagination.next_cursor and a null
// or empty cursor means the walk is finished. A server that keeps handing back
// the cursor it was given would otherwise loop forever, so a repeated cursor
// also ends the walk.
func (c *Client) ListConnectors(ctx context.Context) ([]Connector, error) {
	var all []Connector
	cursor := ""
	seen := map[string]bool{}
	for {
		q := url.Values{}
		q.Set("page_size", strconv.Itoa(defaultPageSize))
		if cursor != "" {
			q.Set("cursor", cursor)
		}

		var page connectorPage
		if err := c.request(ctx, http.MethodGet, "/v1/connectors?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)

		if page.Pagination.NextCursor == nil || *page.Pagination.NextCursor == "" {
			return all, nil
		}
		next := *page.Pagination.NextCursor
		if seen[next] {
			return all, nil
		}
		seen[next] = true
		cursor = next
	}
}

// listTokenPaged walks every page of an endpoint that hands back an opaque
// continuation token under the page_size and page_token parameters. next
// extracts the items and the token from one decoded page.
func listTokenPaged[P any, T any](ctx context.Context, c *Client, path string, next func(P) ([]T, *string)) ([]T, error) {
	return listCursor(ctx, c, path, nil, "page_size", defaultPageSize, "page_token", next)
}

// listCursor walks every page of an endpoint that hands back an opaque
// continuation token: it requests size items under sizeParam, passes the token
// the page reports back under tokenParam, and stops when the token comes back
// null, empty, or one it already followed. A server that keeps returning a
// token it already gave would otherwise loop forever. query carries any fixed
// parameters; next extracts the items and the token from one decoded page.
func listCursor[P any, T any](ctx context.Context, c *Client, path string, query url.Values, sizeParam string, size int, tokenParam string, next func(P) ([]T, *string)) ([]T, error) {
	var all []T
	token := ""
	seen := map[string]bool{}
	for {
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		q.Set(sizeParam, strconv.Itoa(size))
		if token != "" {
			q.Set(tokenParam, token)
		}

		var page P
		if err := c.request(ctx, http.MethodGet, path+"?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		items, nextToken := next(page)
		all = append(all, items...)

		if nextToken == nil || *nextToken == "" || seen[*nextToken] {
			return all, nil
		}
		seen[*nextToken] = true
		token = *nextToken
	}
}

// ListLibraries walks every page of GET /v1/libraries. The endpoint offers both
// a deprecated offset "page" parameter and an opaque continuation token; the
// token is the supported form.
func (c *Client) ListLibraries(ctx context.Context) ([]Library, error) {
	return listTokenPaged(ctx, c, "/v1/libraries", func(p libraryPage) ([]Library, *string) {
		return p.Data, p.NextPageToken
	})
}

// ListAgents walks every page of GET /v1/agents/pages, the token-paginated
// listing. The offset-paginated GET /v1/agents is deprecated.
func (c *Client) ListAgents(ctx context.Context) ([]Agent, error) {
	return listTokenPaged(ctx, c, "/v1/agents/pages", func(p agentPage) ([]Agent, *string) {
		return p.Data, p.NextPageToken
	})
}

// ListWebhooks returns every webhook in the workspace. The endpoint is not
// paginated and returns a bare array.
func (c *Client) ListWebhooks(ctx context.Context) ([]Webhook, error) {
	var res []Webhook
	if err := c.request(ctx, http.MethodGet, "/v1/webhooks", &res); err != nil {
		return nil, err
	}
	return res, nil
}

// ListTriggers returns every trigger in the workspace. The endpoint is not
// paginated and returns a bare array.
func (c *Client) ListTriggers(ctx context.Context) ([]Trigger, error) {
	var res []Trigger
	if err := c.request(ctx, http.MethodGet, "/v1/triggers", &res); err != nil {
		return nil, err
	}
	return res, nil
}

// ListLibraryAccesses returns every entity a library is shared with. The
// endpoint is not paginated.
func (c *Client) ListLibraryAccesses(ctx context.Context, libraryID string) ([]LibraryAccess, error) {
	var resp libraryAccessList
	endpoint := "/v1/libraries/" + url.PathEscape(libraryID) + "/share"
	if err := c.request(ctx, http.MethodGet, endpoint, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// GetConnector returns one connector by id.
func (c *Client) GetConnector(ctx context.Context, connectorID string) (*Connector, error) {
	var res Connector
	if err := c.request(ctx, http.MethodGet, "/v1/connectors/"+url.PathEscape(connectorID), &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Credential scopes a connector's credentials can be listed at.
const (
	CredentialScopeOrganization = "organization"
	CredentialScopeWorkspace    = "workspace"
)

// ListConnectorCredentials returns the metadata of the credentials configured
// on a connector at one scope. The endpoint is not paginated.
func (c *Client) ListConnectorCredentials(ctx context.Context, connectorID, scope string) ([]ConnectorCredential, error) {
	var resp connectorCredentialList
	endpoint := "/v1/connectors/" + url.PathEscape(connectorID) + "/" + url.PathEscape(scope) + "/credentials"
	if err := c.request(ctx, http.MethodGet, endpoint, &resp); err != nil {
		return nil, err
	}
	return resp.Credentials, nil
}

// ListAgentAliases returns every version alias of an agent. The endpoint is
// not paginated and returns a bare array.
func (c *Client) ListAgentAliases(ctx context.Context, agentID string) ([]AgentAlias, error) {
	var res []AgentAlias
	if err := c.request(ctx, http.MethodGet, "/v1/agents/"+url.PathEscape(agentID)+"/aliases", &res); err != nil {
		return nil, err
	}
	return res, nil
}

// smallPageSize is the page size for the skill and workflow listings, whose
// published defaults are 50 and whose maximum is not documented.
const smallPageSize = 50

// ListSkills walks every page of GET /v2/skills. The endpoint takes its paging
// parameters in camel case and reports the next token as nextPageToken.
func (c *Client) ListSkills(ctx context.Context) ([]Skill, error) {
	return listCursor(ctx, c, "/v2/skills", nil, "pageSize", smallPageSize, "pageToken", func(p skillPage) ([]Skill, *string) {
		return p.Data, p.NextPageToken
	})
}

// ListSkillVersions returns every version of a skill. The endpoint is not
// paginated.
func (c *Client) ListSkillVersions(ctx context.Context, skillID string) ([]SkillVersion, error) {
	var resp skillVersionList
	if err := c.request(ctx, http.MethodGet, "/v2/skills/"+url.PathEscape(skillID)+"/versions", &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// ListWorkflows walks every page of GET /v1/workflows, following next_cursor.
func (c *Client) ListWorkflows(ctx context.Context) ([]Workflow, error) {
	return listCursor(ctx, c, "/v1/workflows", nil, "limit", smallPageSize, "cursor", func(p workflowPage) ([]Workflow, *string) {
		return p.Workflows, p.NextCursor
	})
}

// ListWorkflowDeployments walks every page of GET /v1/workflows/deployments.
// The endpoint lists only deployments with a live worker unless active_only is
// switched off, so it is.
func (c *Client) ListWorkflowDeployments(ctx context.Context) ([]WorkflowDeployment, error) {
	q := url.Values{}
	q.Set("active_only", "false")
	return listCursor(ctx, c, "/v1/workflows/deployments", q, "limit", defaultPageSize, "cursor", func(p workflowDeploymentPage) ([]WorkflowDeployment, *string) {
		return p.Deployments, p.NextCursor
	})
}

// ListWorkflowSchedules walks every page of GET /v1/workflows/schedules.
func (c *Client) ListWorkflowSchedules(ctx context.Context) ([]WorkflowSchedule, error) {
	return listCursor(ctx, c, "/v1/workflows/schedules", nil, "page_size", smallPageSize, "next_page_token", func(p workflowSchedulePage) ([]WorkflowSchedule, *string) {
		return p.Schedules, p.NextPageToken
	})
}

// MaxWorkflowRuns is how many runs ListWorkflowRuns returns at most.
const MaxWorkflowRuns = 100

// ListWorkflowRuns returns the most recently started runs of a workflow,
// newest first, up to MaxWorkflowRuns. It reads one page and does not follow
// the token to older runs, since a busy workflow has an unbounded history.
func (c *Client) ListWorkflowRuns(ctx context.Context, workflowID string) ([]WorkflowRun, error) {
	q := url.Values{}
	q.Set("workflow_identifier", workflowID)
	q.Set("sort_by", "start_time")
	q.Set("order", "desc")
	q.Set("page_size", strconv.Itoa(MaxWorkflowRuns))
	var page workflowRunPage
	if err := c.request(ctx, http.MethodGet, "/v1/workflows/runs?"+q.Encode(), &page); err != nil {
		return nil, err
	}
	return page.Executions, nil
}

// listOffset walks every page of an endpoint paginated by offset and limit
// that returns its items under "items". An empty or short page is the last
// one. A page that starts with an item the walk already collected also ends
// it, so a server that ignores the offset cannot loop forever. idOf names an
// item for that check.
func listOffset[T any](ctx context.Context, c *Client, path string, idOf func(T) string) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	for offset := 0; ; {
		q := url.Values{}
		q.Set("offset", strconv.Itoa(offset))
		q.Set("limit", strconv.Itoa(defaultPageSize))

		var page itemsPage[T]
		if err := c.request(ctx, http.MethodGet, path+"?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		if len(page.Items) == 0 || seen[idOf(page.Items[0])] {
			return all, nil
		}
		for _, item := range page.Items {
			seen[idOf(item)] = true
		}
		all = append(all, page.Items...)
		if len(page.Items) < defaultPageSize {
			return all, nil
		}
		offset += len(page.Items)
	}
}

// ListServiceAccounts returns every service account of the organization.
// Without a workspace filter the endpoint requires the organization admin
// role. Deleted service accounts are not listed.
func (c *Client) ListServiceAccounts(ctx context.Context) ([]ServiceAccount, error) {
	return listOffset(ctx, c, "/v1/service-accounts", func(s ServiceAccount) string { return s.ID })
}

// ListServiceAccountRoleIDs returns the ids of the workspace roles a service
// account holds. The endpoint is not paginated.
func (c *Client) ListServiceAccountRoleIDs(ctx context.Context, serviceAccountID string) ([]string, error) {
	var resp itemsPage[ServiceAccountRole]
	endpoint := "/v1/service-accounts/" + url.PathEscape(serviceAccountID) + "/roles"
	if err := c.request(ctx, http.MethodGet, endpoint, &resp); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(resp.Items))
	for _, r := range resp.Items {
		if r.RoleID != "" {
			ids = append(ids, r.RoleID)
		}
	}
	return ids, nil
}

// ListAssignableRoles returns the workspace roles that can be assigned to a
// service account in a workspace. The endpoint is not paginated.
func (c *Client) ListAssignableRoles(ctx context.Context, workspaceID string) ([]WorkspaceRole, error) {
	var resp itemsPage[WorkspaceRole]
	endpoint := "/v1/service-accounts/assignable-roles?workspace_id=" + url.QueryEscape(workspaceID)
	if err := c.request(ctx, http.MethodGet, endpoint, &resp); err != nil {
		return nil, err
	}
	return resp.Items, nil
}

func IsAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		return apiErr.StatusCode == 401 || apiErr.StatusCode == 403
	}
	return false
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// pageLimit is the largest page the WorkOS list endpoints accept.
const pageLimit = "100"

// maxBodySize bounds one response. A list page holds at most 100 objects.
const maxBodySize = 64 << 20

// maxPages stops a list walk whose cursor never ends.
const maxPages = 10000

// Retry budget. Every call is a read, so a retry never repeats a change.
const (
	// maxRateLimitWait caps the total time one request waits on 429 answers.
	maxRateLimitWait = 60 * time.Second
	// maxRateLimitRetries caps how often one request is retried on 429.
	maxRateLimitRetries = 6
	// maxGatewayRetries is how often a 502, 503 or 504 answer is retried.
	maxGatewayRetries = 2
	// retryBaseDelay is the first backoff step; each retry doubles it.
	retryBaseDelay = time.Second
)

// Client is a read-only client for the WorkOS API.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
	// sleep waits between retries. Tests replace it to run without delay.
	sleep func(ctx context.Context, d time.Duration) error
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// NewClient returns a client for the WorkOS API at baseURL. A nil httpClient
// uses a client with a 60 second timeout.
func NewClient(baseURL, apiKey string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		apiKey:  apiKey,
		http:    httpClient,
		sleep:   sleepCtx,
	}
}

// APIError is a non-2xx answer from the WorkOS API.
type APIError struct {
	StatusCode int
	Path       string
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if e.Code != "" {
		msg = e.Code + ": " + msg
	}
	return fmt.Sprintf("workos: GET %s returned %d: %s", e.Path, e.StatusCode, msg)
}

// IsNotFound reports whether err is a 404 from the API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// classify wraps an API error in the llx kind that matches what WorkOS said.
// A transport error stays unclassified.
func classify(err *APIError) error {
	switch {
	case err.StatusCode == http.StatusUnauthorized:
		// An invalid or revoked key fails every later call the same way.
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case err.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err)
	case err.StatusCode == http.StatusNotFound:
		// The WorkOS API reference documents no error code that tells a
		// feature not enabled for the environment apart from a missing
		// object, so a 404 stays NotFound rather than a guessed
		// NotApplicable.
		return llx.NotFound(err)
	case err.StatusCode == http.StatusTooManyRequests:
		if err.RetryAfter > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(err.RetryAfter))
		}
		return llx.TooManyRequests(err)
	case err.StatusCode >= 500:
		return plugin.ClassifyHTTPStatus(err, err.StatusCode, nil)
	default:
		return err
	}
}

// get calls a GET endpoint and decodes the JSON body into out. A 429 is
// retried after its Retry-After (or an exponential backoff when the header is
// missing) until maxRateLimitWait is spent; a 502, 503 or 504 is retried
// maxGatewayRetries times with exponential backoff.
func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	var waited time.Duration
	rateLimited, gateway := 0, 0
	for {
		apiErr, err := c.getOnce(ctx, path, query, out)
		if err != nil {
			return err
		}
		if apiErr == nil {
			return nil
		}

		var wait time.Duration
		switch apiErr.StatusCode {
		case http.StatusTooManyRequests:
			wait = apiErr.RetryAfter
			if wait <= 0 {
				wait = retryBaseDelay << rateLimited
			}
			if rateLimited >= maxRateLimitRetries || waited+wait > maxRateLimitWait {
				return classify(apiErr)
			}
			rateLimited++
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if gateway >= maxGatewayRetries {
				return classify(apiErr)
			}
			wait = retryBaseDelay << gateway
			gateway++
		default:
			return classify(apiErr)
		}

		log.Debug().Str("path", path).Int("status", apiErr.StatusCode).Dur("wait", wait).Msg("workos: retrying request")
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
		waited += wait
	}
}

// getOnce sends one GET request. A non-2xx answer comes back as an
// unclassified *APIError so get can decide whether to retry it.
func (c *Client) getOnce(ctx context.Context, path string, query url.Values, out any) (*APIError, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBodySize {
		return nil, llx.MalformedData(fmt.Errorf("workos: GET %s returned more than %d bytes", path, maxBodySize))
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
		var payload struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		if json.Unmarshal(body, &payload) == nil {
			apiErr.Code = payload.Code
			apiErr.Message = payload.Message
			if apiErr.Message == "" {
				apiErr.Message = payload.Error
			}
		}
		apiErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		return apiErr, nil
	}

	if err := json.Unmarshal(body, out); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("workos: decoding GET %s: %w", path, err))
	}
	return nil, nil
}

// parseRetryAfter reads a Retry-After header in seconds or as an HTTP date.
// It returns 0 when the header is absent or does not parse.
func parseRetryAfter(s string, now time.Time) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs > 0 {
			return time.Duration(secs) * time.Second
		}
		return 0
	}
	if t, err := http.ParseTime(s); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

type listMetadata struct {
	Before *string `json:"before"`
	After  *string `json:"after"`
}

type listResponse[T any] struct {
	Data         []T          `json:"data"`
	ListMetadata listMetadata `json:"list_metadata"`
}

// listAll walks a cursor-paginated list endpoint to its end.
func listAll[T any](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = append([]string(nil), v...)
	}
	q.Set("limit", pageLimit)
	q.Set("order", "asc")

	var all []T
	seen := map[string]bool{}
	for page := 0; page < maxPages; page++ {
		var res listResponse[T]
		if err := c.get(ctx, path, q, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Data...)

		after := res.ListMetadata.After
		if after == nil || *after == "" || len(res.Data) == 0 {
			return all, nil
		}
		if seen[*after] {
			return nil, fmt.Errorf("workos: GET %s returned the cursor %q twice", path, *after)
		}
		seen[*after] = true
		q.Set("after", *after)
	}
	return nil, fmt.Errorf("workos: GET %s did not finish after %d pages", path, maxPages)
}

// SlimRole is a role reference by slug.
type SlimRole struct {
	Slug string `json:"slug"`
}

// OrganizationDomain is a domain of an organization.
type OrganizationDomain struct {
	ID                   string  `json:"id"`
	OrganizationID       string  `json:"organization_id"`
	Domain               string  `json:"domain"`
	State                *string `json:"state"`
	VerificationStrategy *string `json:"verification_strategy"`
	VerificationPrefix   *string `json:"verification_prefix"`
	CreatedAt            *string `json:"created_at"`
	UpdatedAt            *string `json:"updated_at"`
}

// Organization is a WorkOS organization.
type Organization struct {
	ID                               string               `json:"id"`
	Name                             string               `json:"name"`
	AllowProfilesOutsideOrganization *bool                `json:"allow_profiles_outside_organization"`
	Domains                          []OrganizationDomain `json:"domains"`
	Metadata                         map[string]string    `json:"metadata"`
	ExternalID                       *string              `json:"external_id"`
	StripeCustomerID                 *string              `json:"stripe_customer_id"`
	CreatedAt                        *string              `json:"created_at"`
	UpdatedAt                        *string              `json:"updated_at"`
}

// ConnectionDomain is a domain an SSO connection is bound to.
type ConnectionDomain struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
}

// Connection is an SSO connection.
type Connection struct {
	ID             string             `json:"id"`
	OrganizationID *string            `json:"organization_id"`
	ConnectionType string             `json:"connection_type"`
	Name           string             `json:"name"`
	State          string             `json:"state"`
	Domains        []ConnectionDomain `json:"domains"`
	CreatedAt      *string            `json:"created_at"`
	UpdatedAt      *string            `json:"updated_at"`
}

// DirectoryMetadata counts a directory's users and groups.
type DirectoryMetadata struct {
	Users *struct {
		Active   int64 `json:"active"`
		Inactive int64 `json:"inactive"`
	} `json:"users"`
	Groups *int64 `json:"groups"`
}

// Directory is a Directory Sync directory.
type Directory struct {
	ID             string             `json:"id"`
	OrganizationID *string            `json:"organization_id"`
	Type           string             `json:"type"`
	State          string             `json:"state"`
	Name           string             `json:"name"`
	Domain         *string            `json:"domain"`
	Metadata       *DirectoryMetadata `json:"metadata"`
	CreatedAt      *string            `json:"created_at"`
	UpdatedAt      *string            `json:"updated_at"`
}

// DirectoryUser is a user provisioned by a directory.
type DirectoryUser struct {
	ID               string         `json:"id"`
	DirectoryID      string         `json:"directory_id"`
	OrganizationID   *string        `json:"organization_id"`
	IdpID            string         `json:"idp_id"`
	Email            *string        `json:"email"`
	FirstName        *string        `json:"first_name"`
	LastName         *string        `json:"last_name"`
	JobTitle         *string        `json:"job_title"`
	Username         *string        `json:"username"`
	State            string         `json:"state"`
	CustomAttributes map[string]any `json:"custom_attributes"`
	Role             *SlimRole      `json:"role"`
	Roles            []SlimRole     `json:"roles"`
	// Groups are the directory groups the user belongs to. Nil when the
	// answer carried no groups key, which differs from an empty list.
	Groups    []DirectoryUserGroup `json:"groups"`
	CreatedAt *string              `json:"created_at"`
	UpdatedAt *string              `json:"updated_at"`
}

// DirectoryUserGroup is a group reference embedded in a directory user.
type DirectoryUserGroup struct {
	ID string `json:"id"`
}

// DirectoryGroup is a group provisioned by a directory.
type DirectoryGroup struct {
	ID             string  `json:"id"`
	IdpID          string  `json:"idp_id"`
	DirectoryID    string  `json:"directory_id"`
	OrganizationID *string `json:"organization_id"`
	Name           string  `json:"name"`
	CreatedAt      *string `json:"created_at"`
	UpdatedAt      *string `json:"updated_at"`
}

// User is an AuthKit user.
type User struct {
	ID                string            `json:"id"`
	Email             string            `json:"email"`
	EmailVerified     bool              `json:"email_verified"`
	FirstName         *string           `json:"first_name"`
	LastName          *string           `json:"last_name"`
	ExternalID        *string           `json:"external_id"`
	Metadata          map[string]string `json:"metadata"`
	LastSignInAt      *string           `json:"last_sign_in_at"`
	Locale            *string           `json:"locale"`
	ProfilePictureURL *string           `json:"profile_picture_url"`
	CreatedAt         *string           `json:"created_at"`
	UpdatedAt         *string           `json:"updated_at"`
}

// AuthenticationFactor is an MFA factor enrolled by a user. Only metadata is
// decoded: the TOTP secret, QR code and URI are never read.
type AuthenticationFactor struct {
	ID        string  `json:"id"`
	Type      string  `json:"type"`
	UserID    *string `json:"user_id"`
	CreatedAt *string `json:"created_at"`
	UpdatedAt *string `json:"updated_at"`
	TOTP      *struct {
		Issuer string `json:"issuer"`
	} `json:"totp"`
}

// OrganizationMembership links a user to an organization.
type OrganizationMembership struct {
	ID               string     `json:"id"`
	UserID           string     `json:"user_id"`
	OrganizationID   string     `json:"organization_id"`
	Status           string     `json:"status"`
	DirectoryManaged bool       `json:"directory_managed"`
	Role             *SlimRole  `json:"role"`
	Roles            []SlimRole `json:"roles"`
	User             *User      `json:"user"`
	CreatedAt        *string    `json:"created_at"`
	UpdatedAt        *string    `json:"updated_at"`
}

// Role is an environment or organization role.
type Role struct {
	ID               string   `json:"id"`
	Slug             string   `json:"slug"`
	Name             string   `json:"name"`
	Description      *string  `json:"description"`
	Type             string   `json:"type"`
	ResourceTypeSlug *string  `json:"resource_type_slug"`
	Permissions      []string `json:"permissions"`
	CreatedAt        *string  `json:"created_at"`
	UpdatedAt        *string  `json:"updated_at"`
}

// WebhookEndpoint is a webhook endpoint. Of its URL only the scheme and host
// are kept, since a URL can carry credentials in its user info, path or
// query. The signing secret is never decoded.
type WebhookEndpoint struct {
	ID        string
	URLHost   string
	URLScheme string
	Status    string
	Events    []string
	CreatedAt *string
	UpdatedAt *string
}

// UnmarshalJSON decodes a webhook endpoint and reduces endpoint_url to its
// scheme and host.
func (w *WebhookEndpoint) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID          string   `json:"id"`
		EndpointURL string   `json:"endpoint_url"`
		Status      string   `json:"status"`
		Events      []string `json:"events"`
		CreatedAt   *string  `json:"created_at"`
		UpdatedAt   *string  `json:"updated_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*w = WebhookEndpoint{
		ID:        raw.ID,
		Status:    raw.Status,
		Events:    raw.Events,
		CreatedAt: raw.CreatedAt,
		UpdatedAt: raw.UpdatedAt,
	}
	w.URLScheme, w.URLHost = urlSchemeHost(raw.EndpointURL)
	return nil
}

// urlSchemeHost returns the lower-cased scheme and the host (with port) of a
// URL. Both are empty when the URL does not parse or has no host.
func urlSchemeHost(raw string) (scheme, host string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", ""
	}
	return strings.ToLower(u.Scheme), u.Host
}

// APIKey is an organization API key. Only the obfuscated value is decoded.
type APIKey struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	ObfuscatedValue string   `json:"obfuscated_value"`
	LastUsedAt      *string  `json:"last_used_at"`
	ExpiresAt       *string  `json:"expires_at"`
	Permissions     []string `json:"permissions"`
	CreatedAt       *string  `json:"created_at"`
	UpdatedAt       *string  `json:"updated_at"`
}

// AuditLogConfiguration is an organization's audit log retention and log
// stream.
type AuditLogConfiguration struct {
	OrganizationID        string  `json:"organization_id"`
	RetentionPeriodInDays *int64  `json:"retention_period_in_days"`
	State                 *string `json:"state"`
	LogStream             *struct {
		ID           string  `json:"id"`
		Type         string  `json:"type"`
		State        string  `json:"state"`
		LastSyncedAt *string `json:"last_synced_at"`
		CreatedAt    *string `json:"created_at"`
	} `json:"log_stream"`
}

func orgQuery(organizationID string) url.Values {
	q := url.Values{}
	if organizationID != "" {
		q.Set("organization_id", organizationID)
	}
	return q
}

// ListOrganizations lists all organizations.
func (c *Client) ListOrganizations(ctx context.Context) ([]Organization, error) {
	return listAll[Organization](ctx, c, "/organizations", nil)
}

// ListConnections lists SSO connections, optionally of one organization.
func (c *Client) ListConnections(ctx context.Context, organizationID string) ([]Connection, error) {
	return listAll[Connection](ctx, c, "/connections", orgQuery(organizationID))
}

// ListDirectories lists directories, optionally of one organization.
func (c *Client) ListDirectories(ctx context.Context, organizationID string) ([]Directory, error) {
	return listAll[Directory](ctx, c, "/directories", orgQuery(organizationID))
}

// ListDirectoryUsers lists the users of a directory, optionally only the
// members of one directory group.
func (c *Client) ListDirectoryUsers(ctx context.Context, directoryID, groupID string) ([]DirectoryUser, error) {
	q := url.Values{}
	if groupID != "" {
		q.Set("group", groupID)
	}
	return listAll[DirectoryUser](ctx, c, "/directories/"+url.PathEscape(directoryID)+"/users", q)
}

// ListDirectoryGroups lists the groups of a directory, optionally only the
// groups one directory user belongs to.
func (c *Client) ListDirectoryGroups(ctx context.Context, directoryID, userID string) ([]DirectoryGroup, error) {
	q := url.Values{}
	if userID != "" {
		q.Set("user", userID)
	}
	return listAll[DirectoryGroup](ctx, c, "/directories/"+url.PathEscape(directoryID)+"/groups", q)
}

// ListUsers lists all AuthKit users.
func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	return listAll[User](ctx, c, "/user_management/users", nil)
}

// ListAuthenticationFactors lists a user's MFA factors.
func (c *Client) ListAuthenticationFactors(ctx context.Context, userID string) ([]AuthenticationFactor, error) {
	return listAll[AuthenticationFactor](ctx, c, "/user_management/users/"+url.PathEscape(userID)+"/auth_factors", nil)
}

// membershipStatuses are all membership states. The API returns only active
// memberships unless asked for the others.
var membershipStatuses = []string{"active", "inactive", "pending"}

// ListOrganizationMemberships lists the memberships of an organization or of
// a user, in every status. One of the two IDs must be set.
func (c *Client) ListOrganizationMemberships(ctx context.Context, organizationID, userID string) ([]OrganizationMembership, error) {
	if organizationID == "" && userID == "" {
		return nil, errors.New("workos: listing memberships needs an organization or a user")
	}
	q := orgQuery(organizationID)
	if userID != "" {
		q.Set("user_id", userID)
	}
	q["statuses"] = membershipStatuses
	return listAll[OrganizationMembership](ctx, c, "/user_management/organization_memberships", q)
}

// roleList is the roles response. The endpoint returns every role at once:
// the WorkOS Go SDK's RoleList has no list_metadata and is fetched with one
// request.
type roleList struct {
	Data []Role `json:"data"`
}

// ListEnvironmentRoles lists the roles defined for the environment.
func (c *Client) ListEnvironmentRoles(ctx context.Context) ([]Role, error) {
	var res roleList
	if err := c.get(ctx, "/authorization/roles", nil, &res); err != nil {
		return nil, err
	}
	return res.Data, nil
}

// ListOrganizationRoles lists the roles available in an organization.
func (c *Client) ListOrganizationRoles(ctx context.Context, organizationID string) ([]Role, error) {
	var res roleList
	if err := c.get(ctx, "/authorization/organizations/"+url.PathEscape(organizationID)+"/roles", nil, &res); err != nil {
		return nil, err
	}
	return res.Data, nil
}

// ListWebhookEndpoints lists the environment's webhook endpoints.
func (c *Client) ListWebhookEndpoints(ctx context.Context) ([]WebhookEndpoint, error) {
	return listAll[WebhookEndpoint](ctx, c, "/webhook_endpoints", nil)
}

// ListOrganizationAPIKeys lists an organization's API keys.
func (c *Client) ListOrganizationAPIKeys(ctx context.Context, organizationID string) ([]APIKey, error) {
	return listAll[APIKey](ctx, c, "/organizations/"+url.PathEscape(organizationID)+"/api_keys", nil)
}

// GetAuditLogConfiguration returns an organization's audit log configuration.
func (c *Client) GetAuditLogConfiguration(ctx context.Context, organizationID string) (*AuditLogConfiguration, error) {
	var res AuditLogConfiguration
	if err := c.get(ctx, "/organizations/"+url.PathEscape(organizationID)+"/audit_log_configuration", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

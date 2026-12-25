// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/logger/zerologadapter"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// GrafanaConnection holds the HTTP client and auth state for a Grafana instance.
type GrafanaConnection struct {
	plugin.Connection
	Conf    *inventory.Config
	asset   *inventory.Asset
	client  *http.Client
	baseURL string
	token   string
	// user is set for basic authentication; token then holds the password.
	user string
}

// NewGrafanaConnection constructs a GrafanaConnection, resolving credentials and
// base URL from vault credentials, conf options, or environment variables.
// A password credential with a user authenticates with basic auth (user and
// password); without a user its secret is a service account token. A secret
// and baseURL are required; an error is returned if either is absent.
func NewGrafanaConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*GrafanaConnection, error) {
	conn := &GrafanaConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	// Resolve token: vault credential (CredentialType_password) takes precedence over env.
	token := os.Getenv("GRAFANA_TOKEN")
	user := ""
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password {
			token = string(cred.Secret)
			user = strings.TrimSpace(cred.User)
		} else {
			log.Warn().Str("credential-type", cred.Type.String()).Msg("unsupported credential type for Grafana provider")
		}
	}
	token = strings.TrimSpace(token)
	if user != "" && token == "" {
		return nil, errors.New("a password is required for Grafana user " + user + ", pass --password '<password>' or set GRAFANA_PASSWORD environment variable")
	}
	if token == "" {
		return nil, errors.New("a valid Grafana token is required, pass --token '<yourtoken>' or set GRAFANA_TOKEN environment variable")
	}

	// Resolve base URL: conf option takes precedence over env.
	baseURL := os.Getenv("GRAFANA_URL")
	if conf.Options != nil {
		if v, ok := conf.Options["url"]; ok && v != "" {
			baseURL = v
		}
	}
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "" {
		return nil, errors.New("a Grafana instance URL is required, pass --url '<url>' or set GRAFANA_URL environment variable")
	}

	// Build a retryablehttp client that handles transient failures automatically.
	// The 30s timeout is set on the inner HTTPClient so it applies per attempt
	// rather than to the whole RoundTrip — otherwise the retry budget is
	// silently capped by the overall deadline (RetryMax retries with default
	// backoff easily exceed 30s, and the standard client's Timeout would kill
	// them mid-flight). A 3-minute outer Timeout bounds the worst case
	// (4 attempts × 30s + ~7s of 1s/2s/4s backoff = ~127s) so callers can't be
	// blocked indefinitely if every attempt slow-burns to the per-attempt cap.
	retryClient := retryablehttp.NewClient()
	retryClient.RetryMax = 3
	retryClient.Logger = zerologadapter.New(log.Logger)
	retryClient.HTTPClient.Timeout = 30 * time.Second
	httpClient := retryClient.StandardClient()
	httpClient.Timeout = 3 * time.Minute

	conn.token = token
	conn.user = user
	conn.baseURL = baseURL
	conn.client = httpClient

	return conn, nil
}

// Name returns the connection type name.
func (c *GrafanaConnection) Name() string {
	return "grafana"
}

// Asset returns the inventory asset associated with this connection.
func (c *GrafanaConnection) Asset() *inventory.Asset {
	return c.asset
}

// BaseURL returns the trimmed base URL of the Grafana instance.
func (c *GrafanaConnection) BaseURL() string {
	return c.baseURL
}

// OrgID returns the org-id option value, or empty string if not set.
func (c *GrafanaConnection) OrgID() string {
	if c.Conf.Options == nil {
		return ""
	}
	return c.Conf.Options["org-id"]
}

// Get issues an authenticated GET request to baseURL+path and returns the raw
// response. The caller is responsible for closing the response body and checking
// the status code.
func (c *GrafanaConnection) Get(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("grafana: failed to create request for %s: %w", path, err)
	}
	if c.user != "" {
		req.SetBasicAuth(c.user, c.token)
	} else {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if orgID := c.OrgID(); orgID != "" {
		req.Header.Set("X-Grafana-Org-Id", orgID)
	}
	return c.client.Do(req)
}

// grafanaOrgPlatform returns the canonical platform descriptor for a Grafana org.
func grafanaOrgPlatform() *inventory.Platform {
	p := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "grafana", "org"},
	}
	PlatformByName("grafana-org").Apply(p)
	return p
}

// PlatformInfo returns the platform descriptor for this connection.
func (c *GrafanaConnection) PlatformInfo() (*inventory.Platform, error) {
	return grafanaOrgPlatform(), nil
}

const platformIDPrefix = "//platformid.api.mondoo.app/runtime/grafana/address/"

// Organization is the organization the credential is signed in to.
type Organization struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Organization fetches the organization that the asset stands for.
func (c *GrafanaConnection) Organization(ctx context.Context) (*Organization, error) {
	resp, err := c.Get(ctx, "/api/org")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, llx.Unauthenticated(errors.New("grafana: GET /api/org returned status 401"))
	case http.StatusForbidden:
		return nil, llx.Forbidden(errors.New("grafana: GET /api/org returned status 403"), llx.WithPermissions("orgs:read"))
	default:
		return nil, fmt.Errorf("grafana: GET /api/org returned status %d", resp.StatusCode)
	}
	var org Organization
	if err := json.NewDecoder(resp.Body).Decode(&org); err != nil {
		return nil, fmt.Errorf("grafana: decoding /api/org response: %w", err)
	}
	return &org, nil
}

// Identifier returns the platform ID of an organization of this instance.
// Organization IDs count up from 1 on every Grafana server, so the address of
// the server is part of the ID. An orgID of 0 stands for an organization the
// credential may not read.
func (c *GrafanaConnection) Identifier(orgID int64) string {
	id := platformIDPrefix + instanceAddress(c.baseURL)
	if orgID != 0 {
		id += "/org/" + strconv.FormatInt(orgID, 10)
	}
	return id
}

// instanceAddress reduces a base URL to the part that names the server, so the
// scheme, the case of the host and the default port don't make another asset.
// A base URL without a scheme never becomes a platform ID: the request for the
// organization fails on it first, and the connection with it.
func instanceAddress(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return strings.ToLower(baseURL)
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // an IPv6 literal
	}
	port := u.Port()
	if port != "" && (u.Scheme != "http" || port != "80") && (u.Scheme != "https" || port != "443") {
		host += ":" + port
	}
	return host + strings.TrimRight(u.EscapedPath(), "/")
}

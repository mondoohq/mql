// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	OptionURL          = "url"
	OptionOrganization = "organization"

	EnvAuthToken    = "SENTRY_AUTH_TOKEN"
	EnvOrganization = "SENTRY_ORG"
	EnvURL          = "SENTRY_URL"

	// DefaultURL is sentry.io. Organizations whose data lives in another
	// region, such as https://de.sentry.io, or self-hosted Sentry set --url.
	DefaultURL = "https://sentry.io"

	// httpTimeout bounds a single request, so a stalled server cannot block a
	// field forever.
	httpTimeout = 60 * time.Second
)

type SentryConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	baseURL      string
	organization string
	client       *Client

	orgLock sync.Mutex
	org     *Organization
}

func NewSentryConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*SentryConnection, error) {
	rawURL := conf.Options[OptionURL]
	if rawURL == "" {
		rawURL = os.Getenv(EnvURL)
	}
	if rawURL == "" {
		rawURL = DefaultURL
	}
	baseURL, err := NormalizeBaseURL(rawURL)
	if err != nil {
		return nil, err
	}

	org := strings.TrimSpace(conf.Options[OptionOrganization])
	if org == "" {
		org = strings.TrimSpace(os.Getenv(EnvOrganization))
	}
	if org == "" {
		return nil, errors.New("a Sentry organization slug is required (set " + EnvOrganization + " or use --organization)")
	}

	token := os.Getenv(EnvAuthToken)
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password && len(cred.Secret) > 0 {
			token = string(cred.Secret)
		}
	}
	if token == "" {
		return nil, errors.New("a Sentry auth token is required (set " + EnvAuthToken + " or use --token)")
	}

	return &SentryConnection{
		Connection:   plugin.NewConnection(id, asset),
		Conf:         conf,
		asset:        asset,
		baseURL:      baseURL,
		organization: org,
		client:       NewClient(baseURL, token, defaultRetryPolicy),
	}, nil
}

// sameOriginRedirects refuses a redirect that leaves the scheme and host of
// the first request, so the auth token is never sent to another server.
func sameOriginRedirects(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("sentry API: stopped after 10 redirects")
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
		return fmt.Errorf("sentry API redirected from %s://%s to %s://%s; not following it with the auth token, use the URL it redirects to with --url",
			first.Scheme, first.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// NormalizeBaseURL turns what the user typed into the server root that the
// API path is appended to: a scheme is added when missing, and a trailing
// slash or a pasted /api/0 suffix is dropped.
func NormalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("a Sentry URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid Sentry URL: " + err.Error())
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("invalid Sentry URL: scheme must be http or https")
	}
	if u.Host == "" {
		return "", errors.New("invalid Sentry URL: missing host")
	}
	// The URL keys the asset, so credentials in it would be exposed.
	if u.User != nil {
		return "", errors.New("invalid Sentry URL: remove the user name and password from it, the auth token authenticates")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.Path = strings.TrimSuffix(u.Path, "/api/0")
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func (c *SentryConnection) Name() string {
	return "sentry"
}

func (c *SentryConnection) Asset() *inventory.Asset {
	return c.asset
}

// BaseURL is the root URL of the Sentry server, without the API path.
func (c *SentryConnection) BaseURL() string {
	return c.baseURL
}

// Organization is the slug of the organization the connection is scoped to.
func (c *SentryConnection) Organization() string {
	return c.organization
}

func (c *SentryConnection) Client() *Client {
	return c.client
}

// OrganizationRecord reads the organization the connection is scoped to once
// and keeps it for the life of the connection. A failed read is not kept, so
// the next call asks again.
func (c *SentryConnection) OrganizationRecord(ctx context.Context) (*Organization, error) {
	c.orgLock.Lock()
	defer c.orgLock.Unlock()
	if c.org != nil {
		return c.org, nil
	}
	org, err := c.client.Organization(ctx, c.organization)
	if err != nil {
		return nil, err
	}
	c.org = org
	return org, nil
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Option keys and credential users stored on the inventory config.
const (
	OptionSubdomain = "subdomain"
	OptionEmail     = "email"

	// OAuthTokenUser marks a password credential that carries an OAuth
	// access token rather than an API token.
	OAuthTokenUser = "oauth-token"
)

// Environment variables read when the matching flag is not set.
const (
	EnvSubdomain  = "ZENDESK_SUBDOMAIN"
	EnvEmail      = "ZENDESK_EMAIL"
	EnvAPIToken   = "ZENDESK_API_TOKEN"
	EnvOAuthToken = "ZENDESK_OAUTH_TOKEN"
)

type ZendeskConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	subdomain string
	// authHeader is the full Authorization header value: Basic for an email
	// and API token, Bearer for an OAuth access token.
	authHeader string
	baseURL    string
	client     *http.Client
	// maxRetryWait caps the total time one request waits between retries.
	maxRetryWait time.Duration
	// retryBackoff is the first wait before retrying a 5xx, doubled on each
	// retry, and the step for a 429 without Retry-After.
	retryBackoff time.Duration
}

// subdomainPattern is what Zendesk accepts as an account subdomain.
var subdomainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// NormalizeSubdomain accepts a bare subdomain, a `<sub>.zendesk.com` host or a
// full `https://<sub>.zendesk.com/...` URL and returns the bare subdomain.
func NormalizeSubdomain(in string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(in))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".zendesk.com")
	if s == "" {
		return "", errors.New("a Zendesk subdomain is required (use --subdomain or set " + EnvSubdomain + ")")
	}
	if !subdomainPattern.MatchString(s) {
		return "", errors.New("invalid Zendesk subdomain: " + in)
	}
	return s, nil
}

func NewZendeskConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*ZendeskConnection, error) {
	subdomain := conf.Options[OptionSubdomain]
	if subdomain == "" {
		subdomain = os.Getenv(EnvSubdomain)
	}
	subdomain, err := NormalizeSubdomain(subdomain)
	if err != nil {
		return nil, err
	}

	authHeader, err := authorization(conf)
	if err != nil {
		return nil, err
	}

	return &ZendeskConnection{
		Connection:   plugin.NewConnection(id, asset),
		Conf:         conf,
		asset:        asset,
		subdomain:    subdomain,
		authHeader:   authHeader,
		baseURL:      "https://" + subdomain + ".zendesk.com",
		client:       &http.Client{Timeout: 60 * time.Second},
		maxRetryWait: 60 * time.Second,
		retryBackoff: time.Second,
	}, nil
}

// authorization builds the Authorization header from the configured
// credentials, falling back to the environment. An OAuth access token wins
// over an email and API token when both are present.
func authorization(conf *inventory.Config) (string, error) {
	var apiToken, oauthToken string
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() != vault.CredentialType_password || len(cred.GetSecret()) == 0 {
			continue
		}
		if cred.GetUser() == OAuthTokenUser {
			oauthToken = string(cred.GetSecret())
		} else {
			apiToken = string(cred.GetSecret())
		}
	}
	if oauthToken == "" {
		oauthToken = os.Getenv(EnvOAuthToken)
	}
	if oauthToken != "" {
		return "Bearer " + oauthToken, nil
	}

	if apiToken == "" {
		apiToken = os.Getenv(EnvAPIToken)
	}
	email := conf.Options[OptionEmail]
	if email == "" {
		email = os.Getenv(EnvEmail)
	}
	if apiToken == "" {
		return "", errors.New("zendesk credentials are required: use --email and --token (or " +
			EnvEmail + " and " + EnvAPIToken + "), or --oauth-token (or " + EnvOAuthToken + ")")
	}
	if email == "" {
		return "", errors.New("an API token needs the email address of its user (use --email or set " + EnvEmail + ")")
	}
	return BasicAuthHeader(email, apiToken), nil
}

// BasicAuthHeader is the Authorization value for an email and API token:
// `{email}/token:{api_token}`, base64 encoded.
func BasicAuthHeader(email, apiToken string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(email+"/token:"+apiToken))
}

func (c *ZendeskConnection) Name() string {
	return "zendesk"
}

func (c *ZendeskConnection) Asset() *inventory.Asset {
	return c.asset
}

// Subdomain returns the account subdomain the connection targets.
func (c *ZendeskConnection) Subdomain() string {
	return c.subdomain
}

// NewConnectionForEndpoint builds a connection that sends its requests to
// baseURL instead of `https://<subdomain>.zendesk.com`. Tests use it to serve
// the API from an httptest server.
func NewConnectionForEndpoint(subdomain, baseURL, authHeader string, client *http.Client) *ZendeskConnection {
	return &ZendeskConnection{
		Connection:   plugin.NewConnection(0, &inventory.Asset{}),
		subdomain:    subdomain,
		authHeader:   authHeader,
		baseURL:      baseURL,
		client:       client,
		maxRetryWait: 2 * time.Second,
		retryBackoff: time.Millisecond,
	}
}

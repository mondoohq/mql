// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	ldapi "github.com/launchdarkly/api-client-go/v27"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/logger/zerologadapter"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// OPTION_API_HOST is the connection option and flag that names the
	// LaunchDarkly instance, for the federal and EU instances.
	OPTION_API_HOST = "api-host"
	// OPTION_TOKEN is the flag that carries the API access token.
	OPTION_TOKEN = "token"

	// ACCESS_TOKEN_VAR is the environment variable read for the access token
	// when no flag or credential gives one.
	ACCESS_TOKEN_VAR = "LAUNCHDARKLY_ACCESS_TOKEN"
	// API_HOST_VAR is the environment variable read for the instance when no
	// flag gives one.
	API_HOST_VAR = "LAUNCHDARKLY_API_HOST"

	// DefaultAPIHost is the commercial LaunchDarkly instance.
	DefaultAPIHost = "https://app.launchdarkly.com"

	// apiVersion pins the REST API version every request is answered in, so
	// the answer does not depend on the default version of the scanning token.
	apiVersion = "20240415"
	// betaAPIVersion is the version the beta endpoints must be called with.
	betaAPIVersion = "beta"
)

type LaunchdarklyConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	apiHost string
	client  *ldapi.APIClient

	identityMu sync.Mutex
	identity   *ldapi.CallerIdentityRep
}

func NewLaunchdarklyConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*LaunchdarklyConnection, error) {
	token := accessToken(conf)
	if token == "" {
		token = os.Getenv(ACCESS_TOKEN_VAR)
	}
	if token == "" {
		return nil, llx.Unauthenticated(errors.New("a LaunchDarkly API access token is required (set " + ACCESS_TOKEN_VAR + " or use --token)"))
	}

	host := ""
	if conf != nil && conf.Options != nil {
		host = conf.Options[OPTION_API_HOST]
	}
	if host == "" {
		host = os.Getenv(API_HOST_VAR)
	}
	apiHost, err := NormalizeAPIHost(host)
	if err != nil {
		return nil, err
	}

	return &LaunchdarklyConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		apiHost:    apiHost,
		client:     NewClient(apiHost, token, nil),
	}, nil
}

// accessToken returns the last password credential of the connection.
func accessToken(conf *inventory.Config) string {
	token := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) != 0 {
			token = string(cred.GetSecret())
		}
	}
	return token
}

// NormalizeAPIHost turns the configured instance into a base URL: an empty
// value is the commercial instance, a bare host name is reached over https,
// and a trailing slash or /api/v2 suffix is dropped because every request
// path carries it.
func NormalizeAPIHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return DefaultAPIHost, nil
	}
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	u, err := url.Parse(host)
	if err != nil || u.Host == "" {
		return "", errors.New("invalid LaunchDarkly API host " + host)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("invalid LaunchDarkly API host " + host + ": the scheme must be https")
	}
	if u.User != nil {
		return "", errors.New("invalid LaunchDarkly API host: it must not carry credentials")
	}
	path := strings.TrimRight(u.Path, "/")
	path = strings.TrimSuffix(path, "/api/v2")
	return u.Scheme + "://" + u.Host + path, nil
}

// Retry budget of every request. A 429 waits as long as Retry-After or
// X-Ratelimit-Reset asks, at most retryWaitCap per attempt, and 5xx answers
// and dropped connections back off exponentially from retryWaitMin. With
// retryMax retries a request waits at most about a minute in all. Variables
// so tests can shorten the waits.
var (
	retryMax     = 3
	retryWaitMin = 1 * time.Second
	retryWaitMax = 8 * time.Second
	retryWaitCap = 20 * time.Second
)

const (
	// attemptTimeout bounds one attempt of a request.
	attemptTimeout = 60 * time.Second
	// requestTimeout bounds a request with all its retries.
	requestTimeout = 5 * time.Minute
)

// NewClient returns an API client for the instance at apiHost that
// authenticates every request with token. A nil base transport uses the
// default one. Requests answered with 429 or a 5xx status are retried (see
// retryBackoff); the last answer is handed to the API client unchanged, so a
// request that still fails is classified by its status.
func NewClient(apiHost string, token string, base http.RoundTripper) *ldapi.APIClient {
	cfg := ldapi.NewConfiguration()
	cfg.Servers = ldapi.ServerConfigurations{{URL: apiHost}}
	cfg.UserAgent = "mql-launchdarkly-provider"
	cfg.HTTPClient = newHTTPClient(token, base)
	return ldapi.NewAPIClient(cfg)
}

func newHTTPClient(token string, base http.RoundTripper) *http.Client {
	if base == nil {
		base = http.DefaultTransport
	}
	rc := retryablehttp.NewClient()
	rc.RetryMax = retryMax
	rc.RetryWaitMin = retryWaitMin
	rc.RetryWaitMax = retryWaitMax
	rc.Backoff = retryBackoff
	rc.ErrorHandler = retryablehttp.PassthroughErrorHandler
	rc.Logger = zerologadapter.New(log.Logger)
	rc.HTTPClient = &http.Client{
		Timeout:   attemptTimeout,
		Transport: &authTransport{token: token, base: base},
	}
	client := rc.StandardClient()
	client.Timeout = requestTimeout
	return client
}

// retryBackoff returns the wait before the next attempt. A 429 or 503 that
// says when to come back (Retry-After in seconds, or X-Ratelimit-Reset in
// Unix epoch milliseconds) is honoured up to retryWaitCap; anything else
// backs off exponentially between min and max.
func retryBackoff(min, max time.Duration, attempt int, resp *http.Response) time.Duration {
	if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
		if d, ok := retryAfter(resp.Header, time.Now()); ok {
			if d > retryWaitCap {
				d = retryWaitCap
			}
			return d
		}
	}
	return retryablehttp.DefaultBackoff(min, max, attempt, nil)
}

// authTransport adds the access token and the pinned API version to every
// request.
type authTransport struct {
	token string
	base  http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", t.token)
	req.Header.Set("LD-API-Version", apiVersionFor(req.URL.Path))
	return t.base.RoundTrip(req)
}

// apiVersionFor returns the API version a request path is called with. The IP
// allowlist is only served as a beta API.
func apiVersionFor(path string) string {
	if strings.HasPrefix(path, "/api/v2/account/ip-allowlist") {
		return betaAPIVersion
	}
	return apiVersion
}

func (c *LaunchdarklyConnection) Name() string {
	return "launchdarkly"
}

func (c *LaunchdarklyConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the LaunchDarkly API client of the connection.
func (c *LaunchdarklyConnection) Client() *ldapi.APIClient {
	return c.client
}

// APIHost returns the base URL of the LaunchDarkly instance.
func (c *LaunchdarklyConnection) APIHost() string {
	return c.apiHost
}

// CallerIdentity returns who the access token authenticates as. The answer
// is read once per connection.
func (c *LaunchdarklyConnection) CallerIdentity(ctx context.Context) (*ldapi.CallerIdentityRep, error) {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	if c.identity != nil {
		return c.identity, nil
	}
	identity, resp, err := c.client.OtherApi.GetCallerIdentity(ctx).Execute()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			// Every valid token may read its own identity, so a 401 here
			// says that the token itself is not accepted.
			return nil, llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		}
		return nil, Classify(err, resp, "")
	}
	if identity == nil {
		return nil, llx.MalformedData(errors.New("LaunchDarkly returned no caller identity"))
	}
	c.identity = identity
	return identity, nil
}

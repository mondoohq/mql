// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/cockroachdb/errors"
	"github.com/google/go-github/v94/github"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/mitchellh/hashstructure/v2"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/logger/zerologadapter"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	OPTION_TOKEN                   = "token"
	OPTION_REPOS                   = "repos"
	OPTION_REPOS_EXCLUDE           = "repos-exclude"
	OPTION_APP_ID                  = "app-id"
	OPTION_APP_INSTALLATION_ID     = "app-installation-id"
	OPTION_APP_PRIVATE_KEY         = "app-private-key"
	OPTION_APP_PRIVATE_KEY_CONTENT = "app-private-key-content"
	OPTION_ENTERPRISE_URL          = "enterprise-url"
)

// enterpriseVersionHeader is the response header a GitHub Enterprise Server
// installation stamps on every API response. GitHub.com and GitHub Enterprise
// Cloud do not send it, which is what makes its presence a reliable way to
// tell a self-hosted installation apart from the hosted product.
const enterpriseVersionHeader = "X-GitHub-Enterprise-Version"

// githubRequestTimeout bounds a single HTTP attempt end-to-end (dial, TLS,
// headers, body). Without it a connection that stops responding blocks the
// calling goroutine indefinitely — and scans execute assets with
// parallelism=1, so one stuck call silently wedges the entire scan until
// something external kills the process. GitHub API responses are bounded
// JSON documents; even large tree listings finish in seconds.
const githubRequestTimeout = 5 * time.Minute

// connectMaxRateLimitWait is the longest rate-limit wait accepted while a
// connection is verified. Nothing has been scanned yet, so a token that is
// already limited for longer than this fails right away. Requests made later
// in the scan wait for the reset, however far away, so that a large
// organization that uses up its quota half-way still finishes.
const connectMaxRateLimitWait = time.Minute

// maxRateLimitWaitKey is the request context key for the longest rate-limit
// wait (a time.Duration) the request accepts.
type maxRateLimitWaitKey struct{}

type GithubConnection struct {
	plugin.Connection
	asset  *inventory.Asset
	client *github.Client
	ctx    context.Context

	// Base URL the connection was pointed at, empty for GitHub.com and GitHub
	// Enterprise Cloud.
	enterpriseURL string

	// Web host of the enterprise URL, empty for github.com and for a host
	// name that fails validHost. The platform ids of the connection carry it.
	host string

	// The installed release cannot change under a running scan, so it is read
	// once and shared: both github.metadata and every organization's feature
	// availability ask for it.
	enterpriseVersionOnce sync.Once
	enterpriseVersion     string
	enterpriseVersionErr  error

	// Used to avoid verifying a client with the same options more than once
	OptionsHash uint64
}

type githubConnectionOptions struct {
	// Maps to OPTION_ENTERPRISE_URL
	EnterpriseURL string

	// Maps to OPTION_APP_ID
	AppID string
	// Maps to OPTION_APP_INSTALLATION_ID
	AppInstallationID string
	// Maps to OPTION_APP_PRIVATE_KEY
	AppPrivateKeyFile string
	AppPrivateKey     []byte
	// Maps to OPTION_TOKEN or the token environment variables (GH_TOKEN, GITHUB_TOKEN, ...)
	Token string
}

func connectionOptionsFromConfigOptions(conf *inventory.Config) (opts githubConnectionOptions) {
	if conf == nil {
		return
	}

	opts.AppID = conf.Options[OPTION_APP_ID]
	opts.AppInstallationID = conf.Options[OPTION_APP_INSTALLATION_ID]
	opts.AppPrivateKeyFile = conf.Options[OPTION_APP_PRIVATE_KEY]
	opts.EnterpriseURL = conf.Options[OPTION_ENTERPRISE_URL]
	opts.Token = conf.Options[OPTION_TOKEN]

	for _, cred := range conf.Credentials {
		switch cred.Type {

		case vault.CredentialType_private_key:
			if opts.AppPrivateKeyFile == "" {
				opts.AppPrivateKey = cred.Secret
			}

		case vault.CredentialType_password:
			if opts.Token == "" {
				opts.Token = string(cred.Secret)
			}
		}
	}

	return
}

func NewGithubConnection(id uint32, asset *inventory.Asset) (*GithubConnection, error) {
	if asset.Connections == nil {
		return nil, errors.New("no connection details for the asset")
	}
	connectionOpts := connectionOptionsFromConfigOptions(asset.Connections[0])

	var clientOpts []github.ClientOptionsFunc
	var host string
	if connectionOpts.EnterpriseURL != "" {
		parsedUrl, err := url.Parse(connectionOpts.EnterpriseURL)
		if err != nil {
			return nil, err
		}
		host = enterpriseHost(parsedUrl)

		baseUrl := parsedUrl.JoinPath("api/v3/")
		uploadUrl := parsedUrl.JoinPath("api/uploads/")
		clientOpts = append(clientOpts, github.WithEnterpriseURLs(baseUrl.String(), uploadUrl.String()))
	}

	var client *github.Client
	var err error
	if connectionOpts.AppID != "" {
		client, err = newGithubAppClient(connectionOpts, clientOpts...)
	} else {
		client, err = newGithubTokenClient(connectionOpts, clientOpts...)
	}
	if err != nil {
		return nil, err
	}

	// set the context so github client can handle backoff
	// (default behaviour is to send fake 403 response bypassing the retry logic)
	ctx := context.WithValue(context.Background(), github.SleepUntilPrimaryRateLimitResetWhenRateLimited, true)

	// store the hash of the config options used to generate this client
	hash, err := hashstructure.Hash(connectionOpts, hashstructure.FormatV2, nil)
	if err != nil {
		return nil, err
	}

	return &GithubConnection{
		Connection:    plugin.NewConnection(id, asset),
		asset:         asset,
		client:        client,
		ctx:           ctx,
		enterpriseURL: connectionOpts.EnterpriseURL,
		host:          host,
		OptionsHash:   hash,
	}, nil
}

// enterpriseHost returns the host that goes into the platform ids, or "" when
// the ids carry no host. Every enterprise URL other than github.com gets a
// host: GitHub Enterprise Cloud with data residency (<name>.ghe.com) and
// GitHub Enterprise Server. The host is the host name in lower case, without
// the port. On a <name>.ghe.com host, a leading "api." label is the API form
// of the same host (api.<name>.ghe.com) and is dropped. github.com, and a host
// name that fails validHost, keep the ids without a host.
func enterpriseHost(enterpriseURL *url.URL) string {
	host := strings.ToLower(enterpriseURL.Hostname())
	if strings.HasSuffix(host, ".ghe.com") {
		host = strings.TrimPrefix(host, "api.")
	}
	if host == "github.com" || host == "api.github.com" || !validHost(host) {
		return ""
	}
	return host
}

// validHost reports whether host has only a-z, 0-9, '-' and '.', does not
// start or end with '.' or '-', and has no "..".
func validHost(host string) bool {
	if host == "" || strings.Contains(host, "..") {
		return false
	}
	if strings.Trim(host, ".-") != host {
		return false
	}
	return !strings.ContainsFunc(host, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.'
	})
}

// EnterpriseVersion reports the release a GitHub Enterprise Server
// installation runs, read from the version header the installation stamps on
// its API responses. It is empty on GitHub.com and on GitHub Enterprise Cloud,
// neither of which sends the header, and on an installation configured to
// withhold it.
func (c *GithubConnection) EnterpriseVersion() (string, error) {
	c.enterpriseVersionOnce.Do(func() {
		// Zen is the cheapest endpoint that answers on both GitHub.com and a
		// GitHub Enterprise Server installation. Only its headers matter here.
		_, resp, err := c.client.Meta.Zen(c.ctx)
		if err != nil {
			c.enterpriseVersionErr = err
			return
		}
		if resp == nil || resp.Response == nil {
			return
		}
		c.enterpriseVersion = resp.Header.Get(enterpriseVersionHeader)
	})
	return c.enterpriseVersion, c.enterpriseVersionErr
}

// IsEnterpriseServer reports whether the target is a GitHub Enterprise Server
// installation. The version header is authoritative; the configured base URL
// is the fallback for an installation that withholds it.
func (c *GithubConnection) IsEnterpriseServer() (bool, error) {
	version, err := c.EnterpriseVersion()
	if err != nil {
		return false, err
	}
	return version != "" || c.enterpriseURL != "", nil
}

func (c *GithubConnection) Name() string {
	return "github"
}

func (c *GithubConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *GithubConnection) Client() *github.Client {
	return c.client
}

func (c *GithubConnection) Context() context.Context {
	return c.ctx
}

func (c *GithubConnection) Verify() error {
	// perform a quick call to verify the token's validity.
	ctx := context.WithValue(c.ctx, maxRateLimitWaitKey{}, connectMaxRateLimitWait)
	_, resp, err := c.client.Meta.Zen(ctx)
	if err != nil {
		if resp != nil && resp.StatusCode == 401 {
			return errors.New(
				"invalid GitHub token provided. check the value passed with the --token flag or the GH_TOKEN / GITHUB_TOKEN environment variable (GH_ENTERPRISE_TOKEN / GITHUB_ENTERPRISE_TOKEN for GitHub Enterprise Server)",
			)
		}
		return err
	}
	return nil
}

func newGithubAppClient(opts githubConnectionOptions, clientOpts ...github.ClientOptionsFunc) (*github.Client, error) {
	if opts.AppID == "" {
		return nil, errors.New("app-id is required for GitHub App authentication")
	}
	appId, err := strconv.ParseInt(opts.AppID, 10, 32)
	if err != nil {
		return nil, err
	}

	if opts.AppInstallationID == "" {
		return nil, errors.New("app-installation-id is required for GitHub App authentication")
	}
	appInstallationId, err := strconv.ParseInt(opts.AppInstallationID, 10, 32)
	if err != nil {
		return nil, err
	}

	var itr *ghinstallation.Transport
	if opts.AppPrivateKeyFile != "" {
		itr, err = ghinstallation.NewKeyFromFile(http.DefaultTransport, appId, appInstallationId, opts.AppPrivateKeyFile)
	} else {
		itr, err = ghinstallation.New(http.DefaultTransport, appId, appInstallationId, opts.AppPrivateKey)
	}
	if err != nil {
		return nil, err
	}

	if itr == nil {
		return nil, errors.New("app-private-key is required for GitHub App authentication")
	}

	auth := &apiHostTransport{auth: itr}
	// The installation token is added below the retries, not through
	// github.WithTokenSource: it lives for an hour, and a retry that waited out
	// a rate limit needs a fresh one.
	clientOpts = append(clientOpts, github.WithTransport(newGithubRetryableTransport(&http.Client{Transport: auth})))
	client, err := github.NewClient(clientOpts...)
	if err != nil {
		return nil, err
	}
	// The installation token comes from the same API host as every other call.
	itr.BaseURL = client.BaseURL()
	if auth.api, err = url.Parse(client.BaseURL()); err != nil {
		return nil, err
	}
	return client, nil
}

// apiHostTransport sends requests to the API origin through auth, which adds
// the credentials, and all others, such as a followed redirect to a storage
// host, without credentials.
type apiHostTransport struct {
	auth http.RoundTripper
	api  *url.URL
}

func (t *apiHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.api != nil && req.URL.Scheme == t.api.Scheme && strings.EqualFold(req.URL.Host, t.api.Host) {
		return t.auth.RoundTrip(req)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func newGithubTokenClient(opts githubConnectionOptions, clientOpts ...github.ClientOptionsFunc) (*github.Client, error) {
	// if we still have no token, error out
	if opts.Token == "" {
		return nil, errors.New("a valid GitHub token is required, pass --token '<yourtoken>' or set the GH_TOKEN or GITHUB_TOKEN environment variable " +
			"(GH_ENTERPRISE_TOKEN or GITHUB_ENTERPRISE_TOKEN for GitHub Enterprise Server)")
	}

	clientOpts = append(clientOpts,
		github.WithTransport(newGithubRetryableTransport(nil)),
		github.WithAuthToken(opts.Token),
	)
	return github.NewClient(clientOpts...)
}

// newGithubRetryableTransport returns a transport that sends every request
// through httpClient and retries it on rate limits and transient failures.
func newGithubRetryableTransport(httpClient *http.Client) http.RoundTripper {
	retryClient := retryablehttp.NewClient()
	retryClient.RetryMax = 5
	retryClient.Logger = zerologadapter.New(log.Logger)

	if httpClient == nil {
		// A fresh client, not http.DefaultClient: the timeout below must not
		// leak onto the shared default client.
		httpClient = &http.Client{}
	}
	if httpClient.Timeout == 0 {
		httpClient.Timeout = githubRequestTimeout
	}
	// Redirects belong to the GitHub client on top of this transport. It reads
	// the location of some of them instead of following it, and decides which
	// hosts get the credentials.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	retryClient.HTTPClient = httpClient

	retryClient.CheckRetry = func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		// Default Retry Policy would not retry on 403 (adding 429 for good measure)
		if resp != nil && (resp.StatusCode == 403 || resp.StatusCode == 429) {
			if log.Logger.GetLevel() <= zerolog.DebugLevel { // includes Debug and Trace
				e := log.Debug()
				for k, v := range resp.Header {
					e = e.Strs(k, v)
				}
				e.Msg("checking retry")
			}
			if limit, ok := parseRateLimit(resp.Header); ok {
				// The error reaches the caller only when the request is given
				// up on, here or after the last retry.
				if maxWait, ok := ctx.Value(maxRateLimitWaitKey{}).(time.Duration); ok && limit.wait > maxWait {
					return false, errors.Newf("%s, not waiting longer than %s", limit, maxWait)
				}
				return true, errors.New(limit.String()) // Backoff handles the duration
			}
		}
		return retryablehttp.DefaultRetryPolicy(ctx, resp, err)
	}
	retryClient.Backoff = func(min, max time.Duration, attemptNum int, resp *http.Response) time.Duration {
		if resp != nil && (resp.StatusCode == 403 || resp.StatusCode == 429) {
			if log.Logger.GetLevel() <= zerolog.DebugLevel { // includes Debug and Trace
				e := log.Debug()
				for k, v := range resp.Header {
					e = e.Strs(k, v)
				}
				e.Msgf("retrying request, attempt %d", attemptNum)
			}

			if limit, ok := parseRateLimit(resp.Header); ok {
				// The advertised time can already be over while GitHub still
				// refuses requests (clock differences), so back off instead of
				// using up all retries at once.
				floor := min << attemptNum
				if limit.wait < floor {
					return rateLimitWait(floor, attemptNum)
				}
				return rateLimitWait(limit.wait, attemptNum)
			}
		}

		log.Debug().Msgf("falling back to default backoff for attempt %d", attemptNum)
		return retryablehttp.DefaultBackoff(min, max, attemptNum, resp)
	}

	return &retryablehttp.RoundTripper{Client: retryClient}
}

// rateLimit describes the limit a 403 or 429 response reports.
type rateLimit struct {
	kind string
	// wait is how long GitHub asks to hold off.
	wait time.Duration
	// reset is when the limit ends, zero if the response did not say.
	reset time.Time
}

func (l rateLimit) String() string {
	msg := "GitHub API " + l.kind + " rate limit exceeded"
	if l.reset.IsZero() {
		return msg
	}
	return msg + ", resets at " + l.reset.UTC().Format(time.RFC3339)
}

// parseRateLimit reads the rate-limit headers of a refused request.
func parseRateLimit(h http.Header) (rateLimit, bool) {
	// Used when a header does not parse, which must be impossible.
	const fallbackWait = 8 * time.Second

	// Secondary limit: retry-after is the number of seconds to wait.
	if v := h.Get("retry-after"); v != "" {
		sec, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return rateLimit{kind: "secondary", wait: fallbackWait}, true
		}
		wait := time.Duration(sec) * time.Second
		return rateLimit{kind: "secondary", wait: wait, reset: time.Now().Add(wait)}, true
	}
	// Primary limit: x-ratelimit-reset is when the window resets, in UTC epoch
	// seconds.
	if h.Get("x-ratelimit-remaining") == "0" {
		unix, err := strconv.ParseInt(h.Get("x-ratelimit-reset"), 10, 64)
		if err != nil {
			return rateLimit{kind: "primary", wait: fallbackWait}, true
		}
		reset := time.Unix(unix, 0)
		// One extra second, as go-github does: the reset has second precision.
		return rateLimit{kind: "primary", wait: time.Until(reset) + time.Second, reset: reset}, true
	}
	return rateLimit{}, false
}

// rateLimitWait logs a rate-limit wait at warn level before it is slept: at
// the default log level these sleeps are otherwise invisible, and a scan
// waiting out a quota reset looks exactly like a hang.
func rateLimitWait(wait time.Duration, attemptNum int) time.Duration {
	log.Warn().Dur("wait", wait).Int("attempt", attemptNum).Msg("github API rate limited, waiting before retry")
	return wait
}

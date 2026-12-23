// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// DefaultAPIVersion is the REST api-version sent on every versioned call.
	DefaultAPIVersion = "7.1"

	// AdvSecAPIVersion is the api-version of the Advanced Security endpoints,
	// which Azure DevOps publishes only as a preview.
	AdvSecAPIVersion = "7.2-preview.1"

	// AdvSecProductsAPIVersion is the first api-version of the enablement
	// endpoint that reports Secret Protection and Code Security apart. It no
	// longer sends the single switch AdvSecAPIVersion has.
	AdvSecProductsAPIVersion = "7.2-preview.3"

	// PreviewAPIVersion is the api-version of the environment and check
	// endpoints, which Azure DevOps publishes only as a preview.
	PreviewAPIVersion = "7.1-preview.1"

	// DefaultEndpoint is the Azure DevOps Services REST host.
	DefaultEndpoint = "https://dev.azure.com"

	// DefaultAdvSecEndpoint is the Advanced Security REST host.
	DefaultAdvSecEndpoint = "https://advsec.dev.azure.com"

	// DefaultVSSPSEndpoint is the identity REST host.
	DefaultVSSPSEndpoint = "https://vssps.dev.azure.com"

	// RequestTimeout bounds one request of the default http client, from the
	// dial to the end of the body.
	RequestTimeout = 2 * time.Minute

	// MaxRetryAfter is the longest Retry-After the client waits out. A longer
	// one fails the request at once. A caller that bounds a call with its own
	// deadline needs at least MaxRetryAfter plus two RequestTimeouts for a
	// throttled request and its retry.
	MaxRetryAfter = 5 * time.Minute

	continuationHeader = "x-ms-continuationtoken"
	costHeader         = "x-ratelimit-cost"
	projectPageSize    = 100

	maxRetries     = 5
	firstBackoff   = 5 * time.Second
	maxBackoff     = 60 * time.Second
	maxResponseLen = 128 << 20
	// maxPages bounds one list walk. A server that hands out a new
	// continuation token on every page would otherwise never end it.
	maxPages = 1000
)

var orgNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

// RedactUserinfo drops the user information from an address, so that a token
// pasted as https://user:<token>@dev.azure.com/... never reaches an error or a
// log line. A personal access token can sit in the user name as well as in the
// password, so the whole part before the last @ of the authority goes. It works
// on text that does not parse as a URL too, with or without a scheme.
func RedactUserinfo(s string) string {
	prefix, rest := "", s
	if i := strings.Index(s, "://"); i >= 0 {
		prefix, rest = s[:i+3], s[i+3:]
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndex(rest[:end], "@"); at >= 0 {
		rest = rest[at+1:]
	}
	return prefix + rest
}

// ParseOrganization returns the organization name from a bare name, from
// https://dev.azure.com/<org>, or from the legacy https://<org>.visualstudio.com.
// Both addresses are also taken without the scheme, as a browser's address bar
// shows them.
func ParseOrganization(input string) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", errors.New("azure devops: the organization is empty")
	}

	addr := s
	if !strings.Contains(s, "://") && isSchemelessAddress(s) {
		addr = "https://" + s
	}

	name := s
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil {
			// The parse error repeats the whole input, user information included.
			return "", fmt.Errorf("azure devops: cannot parse the organization %q", RedactUserinfo(s))
		}
		host := strings.ToLower(u.Hostname())
		switch {
		case host == "dev.azure.com":
			name, _, _ = strings.Cut(strings.Trim(u.Path, "/"), "/")
		case strings.HasSuffix(host, ".visualstudio.com"):
			name = strings.TrimSuffix(host, ".visualstudio.com")
		default:
			return "", fmt.Errorf("azure devops: %q is not an Azure DevOps Services address", RedactUserinfo(s))
		}
	}

	if !orgNamePattern.MatchString(name) {
		return "", fmt.Errorf("azure devops: %q is not a valid organization name", RedactUserinfo(name))
	}
	return name, nil
}

// isSchemelessAddress reports an Azure DevOps address typed without its scheme:
// dev.azure.com/<org>[/...] or <org>.visualstudio.com[/...], in any case. An
// address with user information is not taken: a browser never shows one, and
// the name check refuses it with the user information left out of the error.
func isSchemelessAddress(s string) bool {
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "dev.azure.com/") {
		return true
	}
	host := lower
	if end := strings.IndexAny(host, "/?#"); end >= 0 {
		host = host[:end]
	}
	return !strings.Contains(host, "@") && strings.HasSuffix(host, ".visualstudio.com")
}

// APIError is a non-success answer from Azure DevOps.
type APIError struct {
	Status  int
	Path    string
	Message string
	// TypeKey is the exception name the service reports, for example
	// GitItemNotFoundException.
	TypeKey string
	// RetryAfter is the server's Retry-After, when it sent one.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("azure devops: HTTP %d on %s: %s", e.Status, e.Path, msg)
}

func (e *APIError) retryable() bool {
	switch e.Status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func apiStatus(err error) int {
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		return apiErr.Status
	}
	return 0
}

// IsUnauthorized reports a rejected credential: HTTP 401, the HTTP 203 sign-in
// page, or the redirect to the sign-in page Azure DevOps answers with for some
// bad tokens.
func IsUnauthorized(err error) bool { return apiStatus(err) == http.StatusUnauthorized }

// IsForbidden reports HTTP 403.
func IsForbidden(err error) bool { return apiStatus(err) == http.StatusForbidden }

// IsNotFound reports HTTP 404. Azure DevOps answers it, with TF200016 or
// TF401019, for a project or repository the principal cannot see as well as for
// one that does not exist.
func IsNotFound(err error) bool { return apiStatus(err) == http.StatusNotFound }

// IsNoAccess reports that the principal may not read the thing it asked for.
func IsNoAccess(err error) bool { return IsUnauthorized(err) || IsForbidden(err) }

// IsAdvSecDisabled reports the 400 VS2150009 answer of the Advanced Security
// alert endpoints for a repository that does not have Advanced Security turned
// on.
func IsAdvSecDisabled(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
		return false
	}
	return strings.Contains(apiErr.Message, "VS2150009") || strings.Contains(apiErr.TypeKey, "VS2150009")
}

// IsEmptyRepoError reports the 404 VS403403 answer of the Items API for a
// repository that has no branches.
func IsEmptyRepoError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		return false
	}
	return strings.Contains(apiErr.TypeKey, "GitItemNotFoundException") || strings.Contains(apiErr.Message, "VS403403")
}

// ClientOptions tunes a Client. The zero value is the production setup.
type ClientOptions struct {
	// Endpoint replaces https://dev.azure.com. Only a loopback address is
	// accepted, so a token can never be pointed at another host. Tests use it
	// to reach an httptest server.
	Endpoint string
	// HTTPClient replaces the default client. The client uses a copy of it that
	// does not follow redirects.
	HTTPClient *http.Client
	// Sleep replaces the wait between retries. Tests make it instant.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Client is the REST client of one organization.
type Client struct {
	org        string
	base       string
	advsecBase string
	vsspsBase  string
	auth       *Authenticator
	http       *http.Client
	sleep      func(ctx context.Context, d time.Duration) error
	costMu     sync.Mutex
	costSum    float64

	// policies caches the branch policies of each project.
	policies memo[[]PolicyConfiguration]
	// acls caches the Git repositories access control list of each token.
	acls memo[*AccessControlList]
	// groups caches the project groups found by name.
	groups memo[*Identity]
	// enablements caches the Advanced Security state of each repository.
	enablements memo[*AdvSecEnablement]
	// securityProducts caches the Secret Protection and Code Security state of
	// each repository.
	securityProducts memo[*SecurityProducts]
	// pipelineSettings caches the pipeline settings of each project.
	pipelineSettings memo[*PipelineSettings]
	// subscriptions caches the service hook subscriptions of the organization.
	subscriptions memo[[]Subscription]
	// viewSubscriptions caches whether each project's subscriptions are visible.
	viewSubscriptions memo[bool]
	// environments caches the pipeline environments of each project.
	environments memo[[]Environment]
	// checks caches the checks of each environment.
	checks memo[[]CheckConfiguration]
	// trees caches the default branch tree of each repository.
	trees memo[[]Item]
}

// NewClient builds a client for one organization.
func NewClient(org string, auth *Authenticator, opts ClientOptions) (*Client, error) {
	if _, err := ParseOrganization(org); err != nil {
		return nil, err
	}
	if auth == nil {
		return nil, errors.New("azure devops: a client needs an authenticator")
	}
	endpoint, err := validateEndpoint(opts.Endpoint)
	if err != nil {
		return nil, err
	}

	// Azure DevOps answers a rejected Bearer token with a 302 to its sign-in
	// page on the same host. Following it would turn a bad credential into a
	// JSON decode error, so getOnce reads the 3xx itself. A caller's client is
	// copied so that its own redirect policy is replaced without changing it.
	var hc *http.Client
	if opts.HTTPClient != nil {
		copied := *opts.HTTPClient
		hc = &copied
	} else {
		hc = &http.Client{Timeout: RequestTimeout}
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sleep := opts.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	advsec, vssps := hostBases(endpoint)
	return &Client{
		org:        org,
		base:       endpoint + "/" + url.PathEscape(org),
		advsecBase: advsec + "/" + url.PathEscape(org),
		vsspsBase:  vssps + "/" + url.PathEscape(org),
		auth:       auth,
		http:       hc,
		sleep:      sleep,
	}, nil
}

// hostBases is the Advanced Security and identity hosts that go with an
// endpoint. Azure DevOps Services serves them on hosts of their own. A loopback
// test endpoint serves them under the /advsec and /vssps path prefixes, so one
// fake server answers all three.
func hostBases(endpoint string) (advsec, vssps string) {
	if endpoint == DefaultEndpoint {
		return DefaultAdvSecEndpoint, DefaultVSSPSEndpoint
	}
	return endpoint + "/advsec", endpoint + "/vssps"
}

// validateEndpoint accepts the empty default or a loopback address. An address
// with user information is refused, since the client would carry it into every
// request address and so into the transport errors.
func validateEndpoint(raw string) (string, error) {
	if raw == "" {
		return DefaultEndpoint, nil
	}
	shown := RedactUserinfo(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("azure devops: %q is not a usable api endpoint", shown)
	}
	if u.User != nil {
		return "", fmt.Errorf("azure devops: the api endpoint %q must not carry user information", shown)
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		return strings.TrimRight(u.String(), "/"), nil
	}
	return "", fmt.Errorf("azure devops: the api endpoint %q must be a loopback address", shown)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Org is the organization name the client talks to.
func (c *Client) Org() string { return c.org }

// BaseURL is the organization root, for example https://dev.azure.com/<org>.
func (c *Client) BaseURL() string { return c.base }

// CostUnits is the sum of the x-ratelimit-cost headers seen so far. Azure
// DevOps throttles by cost, so this is what to watch when tuning parallelism.
func (c *Client) CostUnits() float64 {
	c.costMu.Lock()
	defer c.costMu.Unlock()
	return c.costSum
}

func (c *Client) addCost(h http.Header) {
	v := h.Get(costHeader)
	if v == "" {
		return
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return
	}
	c.costMu.Lock()
	c.costSum += f
	c.costMu.Unlock()
}

// host is the Azure DevOps service a request goes to. Most endpoints live on
// dev.azure.com; Advanced Security and identities have hosts of their own.
type host int

const (
	hostMain host = iota
	hostAdvSec
	hostVSSPS
)

type request struct {
	host      host
	segments  []string
	query     url.Values
	noVersion bool
	// apiVersion replaces DefaultAPIVersion, for an endpoint that exists only
	// as a preview.
	apiVersion string
}

func (c *Client) baseFor(h host) string {
	switch h {
	case hostAdvSec:
		return c.advsecBase
	case hostVSSPS:
		return c.vsspsBase
	}
	return c.base
}

func (c *Client) urlFor(r request) string {
	var b strings.Builder
	b.WriteString(c.baseFor(r.host))
	for _, seg := range r.segments {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(seg))
	}
	q := url.Values{}
	maps.Copy(q, r.query)
	if !r.noVersion {
		version := r.apiVersion
		if version == "" {
			version = DefaultAPIVersion
		}
		q.Set("api-version", version)
	}
	if len(q) > 0 {
		b.WriteByte('?')
		b.WriteString(q.Encode())
	}
	return b.String()
}

// getJSON runs one GET with retries and decodes the body into out. A 429, 502,
// 503 or 504 answer and a request that got no answer at all are retried with
// backoff, at most maxRetries times, while ctx is live.
func (c *Client) getJSON(ctx context.Context, r request, out any) (http.Header, error) {
	target := c.urlFor(r)
	backoff := firstBackoff
	for attempt := 0; ; attempt++ {
		hdr, err := c.getOnce(ctx, target, r.segments, out)
		if err == nil {
			return hdr, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			// net/http reports a cancelled request with the context's cause, and
			// errgroup cancels with the error of the request that failed first.
			// That is another request's answer, so report the cancellation
			// instead: it is neither retried nor classified as this request's.
			return nil, fmt.Errorf("azure devops: GET /%s: %w", strings.Join(r.segments, "/"), ctxErr)
		}
		var apiErr *APIError
		var transErr *transportError
		var retryAfter time.Duration
		switch {
		case errors.As(err, &apiErr):
			if !apiErr.retryable() {
				return nil, err
			}
			retryAfter = apiErr.RetryAfter
		case errors.As(err, &transErr):
			if !transErr.retryable() {
				return nil, err
			}
		default:
			return nil, err
		}
		if attempt >= maxRetries {
			return nil, err
		}

		wait := backoff
		if retryAfter > 0 {
			wait = retryAfter
			if wait > MaxRetryAfter {
				return nil, err
			}
		} else {
			backoff = min(backoff*2, maxBackoff)
		}
		if apiErr != nil {
			log.Debug().Int("status", apiErr.Status).Dur("wait", wait).Int("attempt", attempt+1).
				Msg("azure devops asked to slow down, retrying")
		} else {
			log.Debug().Str("path", transErr.path).Dur("wait", wait).Int("attempt", attempt+1).
				Msg("azure devops request got no answer, retrying")
		}
		if err := c.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// transportError is a request that got no answer from Azure DevOps: the
// connection was refused or reset, the name did not resolve, or the request
// timed out. It carries the request path, never the request headers.
type transportError struct {
	path string
	err  error
}

func (e *transportError) Error() string {
	return fmt.Sprintf("azure devops: GET %s: %v", e.path, e.err)
}

func (e *transportError) Unwrap() error { return e.err }

// net/http has no typed error for these failures, so they are matched on the
// message with the same patterns go-retryablehttp's DefaultRetryPolicy uses.
var (
	redirectsErrorRe     = regexp.MustCompile(`stopped after \d+ redirects\z`)
	schemeErrorRe        = regexp.MustCompile(`unsupported protocol scheme`)
	invalidHeaderErrorRe = regexp.MustCompile(`invalid header`)
	notTrustedErrorRe    = regexp.MustCompile(`certificate is not trusted`)
)

// retryable reports whether the same request can get an answer next time. As
// in go-retryablehttp's DefaultRetryPolicy, a redirect loop, an unsupported
// scheme, an invalid header and a certificate the client does not trust fail
// the same way on every attempt, so they are returned at once.
func (e *transportError) retryable() bool {
	var (
		verifyErr    *tls.CertificateVerificationError
		authorityErr x509.UnknownAuthorityError
		hostnameErr  x509.HostnameError
		invalidErr   x509.CertificateInvalidError
	)
	if errors.As(e.err, &verifyErr) || errors.As(e.err, &authorityErr) ||
		errors.As(e.err, &hostnameErr) || errors.As(e.err, &invalidErr) {
		return false
	}
	msg := e.err.Error()
	for _, re := range []*regexp.Regexp{redirectsErrorRe, schemeErrorRe, invalidHeaderErrorRe, notTrustedErrorRe} {
		if re.MatchString(msg) {
			return false
		}
	}
	return true
}

func (c *Client) getOnce(ctx context.Context, target string, segments []string, out any) (http.Header, error) {
	path := "/" + strings.Join(segments, "/")

	authz, err := c.auth.AuthorizationHeader(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("azure devops: cannot build the request for %s: %w", path, err)
	}
	req.Header.Set("Authorization", authz)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &transportError{path: path, err: err}
	}
	defer resp.Body.Close()
	c.addCost(resp.Header)

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseLen))
	if err != nil {
		return nil, fmt.Errorf("azure devops: reading the answer for %s: %w", path, err)
	}

	switch {
	case resp.StatusCode == http.StatusNonAuthoritativeInfo:
		// A bad token can be answered with the HTML sign-in page and a 203.
		// Seen on dev.azure.com; Azure DevOps Server is refused before this.
		return nil, &APIError{Status: http.StatusUnauthorized, Path: path,
			Message: "Azure DevOps answered with its sign-in page, so the credential was not accepted"}
	case resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther:
		// The sign-in redirect: a request without an accepted credential gets a
		// 302 to the sign-in page. The client does not follow redirects, and
		// neither the Location header nor the body goes into the error.
		return nil, &APIError{Status: http.StatusUnauthorized, Path: path,
			Message: "Azure DevOps redirected the request to its sign-in page, so the credential was not accepted"}
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		// Any other redirect (a moved API, for example) is not a credential
		// problem, so it keeps its own status instead of reading as a 401.
		return nil, &APIError{Status: resp.StatusCode, Path: path,
			Message: "Azure DevOps answered with an unexpected redirect"}
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if out == nil {
			return resp.Header, nil
		}
		if err := json.Unmarshal(body, out); err != nil {
			return nil, fmt.Errorf("azure devops: cannot decode the answer for %s: %w", path, err)
		}
		return resp.Header, nil
	}

	apiErr := &APIError{Status: resp.StatusCode, Path: path, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
	var detail struct {
		Message string `json:"message"`
		TypeKey string `json:"typeKey"`
	}
	if json.Unmarshal(body, &detail) == nil {
		apiErr.Message = detail.Message
		apiErr.TypeKey = detail.TypeKey
	}
	return nil, apiErr
}

func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

type listResponse[T any] struct {
	Count int `json:"count"`
	Value []T `json:"value"`
}

// listAll reads every page of a list endpoint. A page that carries an
// x-ms-continuationtoken header is followed with continuationToken; a token
// the server repeats, or more than maxPages pages, ends the walk with an error
// instead of looping.
func listAll[T any](ctx context.Context, c *Client, r request, pageSize int) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	token := ""
	for pages := 1; ; pages++ {
		q := url.Values{}
		maps.Copy(q, r.query)
		if token != "" {
			q.Set("continuationToken", token)
		}
		page := listResponse[T]{}
		pageReq := r
		pageReq.query = q
		hdr, err := c.getJSON(ctx, pageReq, &page)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Value...)

		next := hdr.Get(continuationHeader)
		if next == "" {
			if pageSize > 0 && len(page.Value) >= pageSize {
				log.Warn().Str("path", "/"+strings.Join(r.segments, "/")).Int("page-size", pageSize).
					Msg("azure devops returned a full page without a continuation token, the list may be truncated")
			}
			return all, nil
		}
		if seen[next] || next == token {
			return nil, fmt.Errorf("azure devops: %s repeated the continuation token, stopping to avoid a loop",
				"/"+strings.Join(r.segments, "/"))
		}
		if pages >= maxPages {
			return nil, fmt.Errorf("azure devops: %s returned more than %d pages, stopping to avoid a loop",
				"/"+strings.Join(r.segments, "/"), maxPages)
		}
		seen[next] = true
		token = next
	}
}

// ConnectionData reads the organization identity. It is the cheapest call that
// proves the credential is a member of the organization.
func (c *Client) ConnectionData(ctx context.Context) (*ConnectionData, error) {
	data := &ConnectionData{}
	if _, err := c.getJSON(ctx, request{segments: []string{"_apis", "connectionData"}, noVersion: true}, data); err != nil {
		return nil, err
	}
	return data, nil
}

// Projects lists every project the principal can see.
func (c *Client) Projects(ctx context.Context) ([]Project, error) {
	return listAll[Project](ctx, c, request{
		segments: []string{"_apis", "projects"},
		query:    url.Values{"$top": {strconv.Itoa(projectPageSize)}},
	}, projectPageSize)
}

// Repositories lists the repositories of one project.
func (c *Client) Repositories(ctx context.Context, project string) ([]Repository, error) {
	return listAll[Repository](ctx, c, request{
		segments: []string{project, "_apis", "git", "repositories"},
	}, 0)
}

// Repository reads one repository by name or id.
func (c *Client) Repository(ctx context.Context, project, repo string) (*Repository, error) {
	// Without the name the path is the list endpoint, which answers 200 with a
	// list that decodes into an empty repository.
	if strings.TrimSpace(project) == "" {
		return nil, errors.New("azure devops: the project name is empty")
	}
	if strings.TrimSpace(repo) == "" {
		return nil, errors.New("azure devops: the repository name is empty")
	}
	out := &Repository{}
	if _, err := c.getJSON(ctx, request{segments: []string{project, "_apis", "git", "repositories", repo}}, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Project reads one project by name or id.
func (c *Client) Project(ctx context.Context, project string) (*Project, error) {
	// Without the name the path is the list endpoint, as for Repository.
	if strings.TrimSpace(project) == "" {
		return nil, errors.New("azure devops: the project name is empty")
	}
	out := &Project{}
	if _, err := c.getJSON(ctx, request{segments: []string{"_apis", "projects", project}}, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Items lists the whole tree of a repository's default branch. A repository
// with no branches answers 404 VS403403, which IsEmptyRepoError recognizes.
func (c *Client) Items(ctx context.Context, project, repoID string) ([]Item, error) {
	return listAll[Item](ctx, c, request{
		segments: []string{project, "_apis", "git", "repositories", repoID, "items"},
		query: url.Values{
			"scopePath":      {"/"},
			"recursionLevel": {"Full"},
		},
	}, 0)
}

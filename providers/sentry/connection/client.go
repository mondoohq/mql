// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"go.mondoo.com/mql/llx"
)

const (
	// perPage is the largest page the list endpoints serve.
	perPage = "100"

	// maxPages caps a cursor walk. At 100 items a page it allows a million
	// records, far beyond any organization, so reaching it means the cursor
	// is not advancing.
	maxPages = 10000

	// maxResponseBytes caps one response body, so a misbehaving server or
	// proxy cannot exhaust memory.
	maxResponseBytes = 64 << 20
)

// retryPolicy bounds the retries of one request. Sentry answers 429 with a
// Retry-After header when a rate limit is hit, and a 502, 503 or 504 from its
// edge is usually gone a moment later.
type retryPolicy struct {
	// maxRetries is the number of retries after the first attempt.
	maxRetries int
	// waitMin and waitMax bound the exponential backoff between attempts
	// for an answer without Retry-After.
	waitMin time.Duration
	waitMax time.Duration
	// maxRetryAfter is the longest Retry-After that is waited out. A longer
	// one returns the 429 at once, so maxRetries waits stay within about a
	// minute per request.
	maxRetryAfter time.Duration
}

var defaultRetryPolicy = retryPolicy{
	maxRetries:    3,
	waitMin:       1 * time.Second,
	waitMax:       8 * time.Second,
	maxRetryAfter: 20 * time.Second,
}

// NewClient builds a client whose requests retry rate-limited and transient
// gateway answers. Every call is a GET, so a retry never repeats a change.
// The timeout applies to each attempt; the last answer of a request that
// keeps failing is returned as is and classified by responseError.
func NewClient(baseURL, token string, policy retryPolicy) *Client {
	rc := retryablehttp.NewClient()
	rc.Logger = nil
	rc.RetryMax = policy.maxRetries
	rc.RetryWaitMin = policy.waitMin
	rc.RetryWaitMax = policy.waitMax
	rc.CheckRetry = policy.checkRetry
	rc.Backoff = policy.backoff
	rc.ErrorHandler = retryablehttp.PassthroughErrorHandler
	rc.HTTPClient = &http.Client{
		Timeout:       httpTimeout,
		CheckRedirect: sameOriginRedirects,
	}
	return &Client{
		baseURL: baseURL,
		token:   token,
		http:    rc.StandardClient(),
	}
}

// checkRetry retries a 429 whose Retry-After is short enough to wait out,
// a 502, 503 or 504, and a request that failed in the network before an
// answer arrived (except the errors retryablehttp knows are permanent, such
// as a bad certificate). A refused redirect is not retried.
func (p retryPolicy) checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		if !isNetworkError(err) {
			return false, err
		}
		return retryablehttp.DefaultRetryPolicy(ctx, resp, err)
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		if d, ok := retryAfter(resp.Header.Get("Retry-After")); ok && d > p.maxRetryAfter {
			return false, nil
		}
		return true, nil
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true, nil
	}
	return false, nil
}

// backoff waits out Retry-After when the server sent one, and backs off
// exponentially otherwise.
func (p retryPolicy) backoff(min, max time.Duration, attempt int, resp *http.Response) time.Duration {
	if resp != nil {
		if d, ok := retryAfter(resp.Header.Get("Retry-After")); ok {
			if d > p.maxRetryAfter {
				return p.maxRetryAfter
			}
			return d
		}
	}
	return retryablehttp.DefaultBackoff(min, max, attempt, nil)
}

// isNetworkError reports whether a request failed in the network: a
// timeout, a refused or reset connection, a failed lookup, or a connection
// closed mid-answer. The *url.Error the HTTP client wraps every failure in is
// looked through, since it reports itself as a net.Error too.
func isNetworkError(err error) bool {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var netErr net.Error
	return errors.As(err, &netErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// Client calls the Sentry web API (/api/0) with an auth token, follows the
// cursor pagination of the Link header, and classifies refusals.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// GetJSON reads a single object from path, relative to /api/0. It reports
// false, with no error, when the server answers 204 No Content.
func (c *Client) GetJSON(ctx context.Context, path string, scope string, out any) (bool, error) {
	body, status, _, err := c.do(ctx, path, nil, scope)
	if err != nil {
		return false, err
	}
	if status == http.StatusNoContent || len(strings.TrimSpace(string(body))) == 0 {
		return false, nil
	}
	return true, decode(body, out, path)
}

// List reads every page of a list endpoint, relative to /api/0.
func List[T any](ctx context.Context, c *Client, path string, scope string) ([]T, error) {
	out := []T{}
	err := walkCursor(func(cursor string) (string, error) {
		q := url.Values{}
		q.Set("per_page", perPage)
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		body, _, header, err := c.do(ctx, path, q, scope)
		if err != nil {
			return "", err
		}
		var page []T
		if err := decode(body, &page, path); err != nil {
			return "", err
		}
		out = append(out, page...)
		return NextCursor(header.Get("Link")), nil
	})
	return out, err
}

// do sends one GET request and returns the response body, or the classified
// error for a non-2xx answer. scope names the auth token scope the endpoint
// requires.
func (c *Client) do(ctx context.Context, path string, query url.Values, scope string) ([]byte, int, http.Header, error) {
	// A path can carry fixed query parameters, such as ?detailed=0.
	path, fixed, _ := strings.Cut(path, "?")
	q, err := url.ParseQuery(fixed)
	if err != nil {
		return nil, 0, nil, err
	}
	for k, v := range query {
		q[k] = v
	}
	u := c.baseURL + "/api/0" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, nil, transportError(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, 0, nil, transportError(err)
	}
	if len(data) > maxResponseBytes {
		return nil, 0, nil, fmt.Errorf("sentry API GET %s: response larger than %d MB", path, maxResponseBytes>>20)
	}
	if err := responseError(resp, data, scope); err != nil {
		return nil, 0, nil, err
	}
	return data, resp.StatusCode, resp.Header, nil
}

func decode(body []byte, out any, what string) error {
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("sentry API returned an unexpected response for %s: %w", what, err))
	}
	return nil
}

// walkCursor calls fetch once per page, passing the cursor of the previous
// page's next link, until a page has no next page. A cursor the server
// already returned means the walk would never end, so it stops with an error.
func walkCursor(fetch func(cursor string) (string, error)) error {
	cursor := ""
	seen := map[string]struct{}{}
	for page := 0; page < maxPages; page++ {
		next, err := fetch(cursor)
		if err != nil {
			return err
		}
		if next == "" {
			return nil
		}
		if _, ok := seen[next]; ok {
			return fmt.Errorf("sentry API returned the cursor %q twice", next)
		}
		seen[next] = struct{}{}
		cursor = next
	}
	return fmt.Errorf("sentry API pagination did not finish after %d pages", maxPages)
}

// NextCursor reads the cursor of the next page from a Link header, or returns
// the empty string when there is no next page. Sentry always sends a next
// link and marks whether it holds anything with results="true|false":
//
//	<https://sentry.io/api/0/...?&cursor=0:0:1>; rel="previous"; results="false"; cursor="0:0:1",
//	<https://sentry.io/api/0/...?&cursor=0:100:0>; rel="next"; results="true"; cursor="0:100:0"
//
// The cursor is taken from the cursor attribute, or from the link's query
// when the attribute is missing, and the request is rebuilt against the
// configured server, so a link to another host is never followed.
func NextCursor(header string) string {
	for _, link := range splitLinks(header) {
		parts := strings.Split(link, ";")
		target := strings.Trim(strings.TrimSpace(parts[0]), "<>")
		attrs := map[string]string{}
		for _, p := range parts[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if !ok {
				continue
			}
			attrs[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
		if attrs["rel"] != "next" {
			continue
		}
		if attrs["results"] != "true" {
			return ""
		}
		if c := attrs["cursor"]; c != "" {
			return c
		}
		if u, err := url.Parse(target); err == nil {
			return u.Query().Get("cursor")
		}
		return ""
	}
	return ""
}

// splitLinks splits a Link header into its links. A comma inside <...> is
// part of the URL, not a separator.
func splitLinks(header string) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range header {
		switch r {
		case '<':
			depth++
		case '>':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, header[start:i])
				start = i + 1
			}
		}
	}
	if rest := strings.TrimSpace(header[start:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

// apiErrorBody is the error envelope the API returns, for example
// {"detail": "You do not have permission to perform this action."}.
type apiErrorBody struct {
	Detail string `json:"detail"`
}

// responseError classifies a non-2xx response by what the server said.
func responseError(resp *http.Response, body []byte, scope string) error {
	if resp == nil {
		return llx.Unavailable(errors.New("sentry API returned no response"))
	}
	status := resp.StatusCode
	if status >= 200 && status < 300 {
		return nil
	}

	msg := strings.TrimSpace(string(body))
	var parsed apiErrorBody
	if json.Unmarshal(body, &parsed) == nil && parsed.Detail != "" {
		msg = parsed.Detail
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	err := fmt.Errorf("sentry API: %d %s", status, msg)
	if req := resp.Request; req != nil && req.URL != nil {
		err = fmt.Errorf("sentry API GET %s: %d %s", req.URL.Path, status, msg)
	}

	switch {
	case status == http.StatusUnauthorized:
		// The token is missing, revoked or expired, so every call on the
		// connection fails the same way.
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case status == http.StatusForbidden:
		if scope != "" {
			return llx.Forbidden(err, llx.WithPermissions(scope))
		}
		return llx.Forbidden(err)
	case status == http.StatusTooManyRequests:
		var opts []llx.ErrorOption
		if d, ok := retryAfter(resp.Header.Get("Retry-After")); ok {
			opts = append(opts, llx.WithRetryAfter(d))
		}
		return llx.TooManyRequests(err, opts...)
	case status >= 500:
		return llx.Unavailable(err)
	default:
		return err
	}
}

// retryAfter reads a Retry-After header given in seconds.
func retryAfter(v string) (time.Duration, bool) {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs < 0 {
		return 0, false
	}
	return time.Duration(secs) * time.Second, true
}

// transportError classifies a request that never got a response. Timeouts,
// refused connections and failed lookups mean the server is not reachable.
func transportError(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return llx.Unavailable(err)
	}
	return err
}

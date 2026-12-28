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

	pagerduty "github.com/PagerDuty/go-pagerduty"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	// pageLimit is the largest page the REST API serves.
	pageLimit = 100
	// maxOffset is the end of classic offset pagination: the API answers 400
	// to a request whose offset plus limit goes past it.
	maxOffset = 10000
	// maxPages stops a paginator that the API keeps telling to continue
	// without returning anything new.
	maxPages = 10000
	// maxRetries is how often a rate-limited request is retried.
	maxRetries = 3
	// maxTransientRetries is how often a 502, 503 or 504 is retried.
	maxTransientRetries = 2
	// transientBackoff is the first wait after a 502, 503 or 504; it doubles
	// with each retry.
	transientBackoff = time.Second
	// maxRetryWait caps the total time one request spends waiting to retry.
	maxRetryWait = 60 * time.Second
	// maxBody caps how much of a single response is read.
	maxBody = 64 << 20
)

// Client reads the PagerDuty REST API. Authentication, the API version header
// and the user agent come from the go-pagerduty client; this type adds the
// offset pagination, rate-limit handling and error classification every
// resource shares.
type Client struct {
	pd       *pagerduty.Client
	endpoint string
	// sleep is replaced in tests so rate-limit retries do not wait.
	sleep func(context.Context, time.Duration) error
}

// NewClient returns a client for the REST API at endpoint.
func NewClient(token string, endpoint string) *Client {
	pd := pagerduty.NewClient(token, pagerduty.WithAPIEndpoint(endpoint))
	pd.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	return &Client{
		pd:       pd,
		endpoint: strings.TrimRight(endpoint, "/"),
		sleep:    sleepCtx,
	}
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

// APIError is a non-2xx response from the REST API.
type APIError struct {
	StatusCode int
	Code       int
	Message    string
	Path       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("pagerduty API %s: %d %s (code %d)", e.Path, e.StatusCode, e.Message, e.Code)
	}
	return fmt.Sprintf("pagerduty API %s: %d", e.Path, e.StatusCode)
}

// IsNotFound reports whether err is a 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// Classify wraps a refused read in the llx error kind that says why (ADR 046).
// Anything it cannot place, a transport failure included, comes back as is.
func Classify(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case apiErr.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err)
	case apiErr.StatusCode == http.StatusPaymentRequired:
		// PagerDuty answers 402 when the account's plan does not include the
		// feature behind the endpoint.
		return llx.NotApplicable(err)
	case apiErr.StatusCode == http.StatusTooManyRequests:
		if apiErr.RetryAfter > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err)
	case apiErr.StatusCode >= 500:
		return plugin.ClassifyHTTPStatus(err, apiErr.StatusCode, nil)
	}
	return err
}

// retryAfter reads how long a rate-limited response asks the client to wait.
// PagerDuty sends ratelimit-reset in seconds; Retry-After is honored too.
func retryAfter(h http.Header) time.Duration {
	for _, name := range []string{"Retry-After", "Ratelimit-Reset"} {
		v := strings.TrimSpace(h.Get(name))
		if v == "" {
			continue
		}
		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return 0
}

// Get reads path with the given query into out. It retries a rate-limited
// request up to maxRetries times, a 502, 503 or 504 up to maxTransientRetries
// times, and returns every other failure classified. All reads are GETs, so a
// retry cannot repeat a change.
func (c *Client) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.get(ctx, path, query)
	if err != nil {
		return Classify(err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("pagerduty API %s: decode response: %w", path, err))
	}
	return nil
}

func (c *Client) get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := c.endpoint + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var waited time.Duration
	rateLimited, transient := 0, 0
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.pd.Do(req, true)
		if err != nil {
			return nil, fmt.Errorf("pagerduty API %s: %w", path, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("pagerduty API %s: read response: %w", path, readErr)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return body, nil
		}

		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path, RetryAfter: retryAfter(resp.Header)}
		var doc struct {
			Error struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &doc) == nil {
			apiErr.Code = doc.Error.Code
			apiErr.Message = doc.Error.Message
		}

		var wait time.Duration
		switch {
		case resp.StatusCode == http.StatusTooManyRequests && rateLimited < maxRetries:
			rateLimited++
			wait = apiErr.RetryAfter
			if wait <= 0 {
				wait = time.Duration(rateLimited) * time.Second
			}
		case isTransient(resp.StatusCode) && transient < maxTransientRetries:
			wait = transientBackoff << transient
			transient++
		default:
			return nil, apiErr
		}
		if waited+wait > maxRetryWait {
			// Waiting longer than the budget would stall the scan; hand the
			// error, with its Retry-After, to the caller instead.
			return nil, apiErr
		}
		waited += wait
		if err := c.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// isTransient reports a gateway or availability failure that a retry can get
// past.
func isTransient(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// ErrTruncated reports a collection that is longer than classic offset
// pagination can read. Returning it, rather than the records read so far,
// keeps a shortened list from passing an assertion about the whole set.
var ErrTruncated = errors.New("list truncated")

// ListAll walks an offset-paginated collection. key names the array in the
// response body (users, teams, services, ...). The API marks the last page
// with more=false; a page that asks for more but returns nothing ends the
// walk, so a stuck cursor cannot loop forever. Classic pagination serves no
// record past offset maxOffset, so a longer collection, like one that
// outlasts maxPages, is an error that says it is truncated.
func ListAll[T any](ctx context.Context, c *Client, path string, key string, query url.Values) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}

	var all []T
	offset := 0
	for page := 0; page < maxPages; page++ {
		if offset >= maxOffset {
			return nil, fmt.Errorf("pagerduty API %s: %w: more than %d %s, the most offset pagination can read", path, ErrTruncated, maxOffset, key)
		}
		limit := min(pageLimit, maxOffset-offset)
		q.Set("limit", strconv.Itoa(limit))
		q.Set("offset", strconv.Itoa(offset))
		var raw map[string]json.RawMessage
		if err := c.Get(ctx, path, q, &raw); err != nil {
			return nil, err
		}
		var items []T
		if data, ok := raw[key]; ok && len(data) > 0 && string(data) != "null" {
			if err := json.Unmarshal(data, &items); err != nil {
				return nil, llx.MalformedData(fmt.Errorf("pagerduty API %s: decode %s: %w", path, key, err))
			}
		}
		all = append(all, items...)

		var more bool
		if data, ok := raw["more"]; ok {
			_ = json.Unmarshal(data, &more)
		}
		if !more || len(items) == 0 {
			return all, nil
		}
		offset += len(items)
	}
	return nil, fmt.Errorf("pagerduty API %s: %w: still more %s after %d pages", path, ErrTruncated, key, maxPages)
}

// AccountSubdomain reads the account subdomain from the html_url of the first
// user. Every account has at least its owner.
func (c *Client) AccountSubdomain(ctx context.Context) (string, error) {
	var res struct {
		Users []struct {
			HTMLURL string `json:"html_url"`
		} `json:"users"`
	}
	if err := c.Get(ctx, "/users", url.Values{"limit": {"1"}}, &res); err != nil {
		return "", err
	}
	if len(res.Users) == 0 {
		return "", errors.New("pagerduty: no users to derive the account subdomain from")
	}
	sub := SubdomainFromHTMLURL(res.Users[0].HTMLURL)
	if sub == "" {
		return "", errors.New("pagerduty: could not derive the account subdomain")
	}
	return sub, nil
}

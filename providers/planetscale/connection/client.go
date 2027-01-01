// Copyright Mondoo, Inc. 2024, 2027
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
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// perPage is the page size requested from list endpoints (the API maximum).
const perPage = 100

const (
	// maxRateLimitRetries bounds how often a 429 answer is retried.
	maxRateLimitRetries = 3
	// maxServerErrorRetries bounds how often a 502, 503 or 504 answer is
	// retried.
	maxServerErrorRetries = 2
	// maxRetryWait caps the time one request spends waiting between retries.
	// A Retry-After that would exceed it is not waited out; the 429 is
	// returned instead.
	maxRetryWait = 60 * time.Second
)

// maxBodySize caps how much of one response body is read. A variable so tests
// can lower it.
var maxBodySize int64 = 64 << 20

// retryBaseDelay is the first backoff delay; each further retry doubles it.
// A variable so tests can shorten it.
var retryBaseDelay = time.Second

// APIError is a non-2xx answer from the PlanetScale API.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Path       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("planetscale API %s: %d %s (%s)", e.Path, e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("planetscale API %s: %d %s", e.Path, e.StatusCode, e.Code)
}

// IsForbidden reports whether err is a 403 answer. A transport error or any
// other status is not.
func IsForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

// IsNotFound reports whether err is a 404 answer.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// Classify wraps a refused API call, or one that could not reach the API, in
// its error kind (ADR 046) and returns any other error unchanged. permissions
// name the service token accesses that would grant the call.
func Classify(err error, permissions ...string) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return plugin.ClassifyTransport(err)
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case apiErr.StatusCode == http.StatusForbidden:
		if len(permissions) > 0 {
			return llx.Forbidden(err, llx.WithPermissions(permissions...))
		}
		return llx.Forbidden(err)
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

// authorization is the Authorization header value. A token with an ID is the
// `<id>:<token>` form; a token without one is sent as a bearer token.
func (c *PlanetscaleConnection) authorization() string {
	if c.tokenID != "" {
		return c.tokenID + ":" + c.token
	}
	return "Bearer " + c.token
}

// Get performs a GET against the API and decodes the JSON body into out.
func (c *PlanetscaleConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.do(ctx, path, query)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("planetscale API %s: decode response: %w", path, err)
	}
	return nil
}

// do performs a GET and retries the answers that a later attempt can turn
// into a success: a 429, after the Retry-After the API asks for, and a 502,
// 503 or 504, with exponential backoff. All calls are reads, so a retry never
// repeats a change. The total wait per request stays within maxRetryWait.
func (c *PlanetscaleConnection) do(ctx context.Context, path string, query url.Values) ([]byte, error) {
	var waited time.Duration
	rateLimited, serverErrors := 0, 0
	for {
		body, err := c.doOnce(ctx, path, query)
		wait, retry := retryDelay(err, &rateLimited, &serverErrors)
		if !retry || waited+wait > maxRetryWait {
			return body, err
		}
		waited += wait
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// retryDelay reports whether err is worth another attempt and how long to
// wait first. It counts the attempts of each kind in rateLimited and
// serverErrors.
func retryDelay(err error, rateLimited, serverErrors *int) (time.Duration, bool) {
	var apiErr *APIError
	if err == nil || !errors.As(err, &apiErr) {
		return 0, false
	}
	switch apiErr.StatusCode {
	case http.StatusTooManyRequests:
		if *rateLimited >= maxRateLimitRetries {
			return 0, false
		}
		*rateLimited++
		if apiErr.RetryAfter > 0 {
			return apiErr.RetryAfter, true
		}
		return retryBaseDelay << (*rateLimited - 1), true
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if *serverErrors >= maxServerErrorRetries {
			return 0, false
		}
		*serverErrors++
		return retryBaseDelay << (*serverErrors - 1), true
	}
	return 0, false
}

func (c *PlanetscaleConnection) doOnce(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", c.authorization())
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("planetscale API %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("planetscale API %s: read response: %w", path, err)
	}
	if int64(len(body)) > maxBodySize {
		return nil, fmt.Errorf("planetscale API %s: response larger than %d bytes", path, maxBodySize)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
		var envelope struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &envelope) == nil {
			apiErr.Code = envelope.Code
			apiErr.Message = envelope.Message
		}
		return nil, apiErr
	}
	return body, nil
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// pageEnvelope is the envelope of page-numbered list endpoints.
type pageEnvelope[T any] struct {
	Data        []T  `json:"data"`
	CurrentPage int  `json:"current_page"`
	NextPage    *int `json:"next_page"`
}

// GetPaged walks every page of a page-numbered list endpoint. It stops with an
// error when the server hands back a next page that does not advance, rather
// than looping or silently returning a truncated list.
func GetPaged[T any](ctx context.Context, c *PlanetscaleConnection, path string, query url.Values) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	q.Set("per_page", strconv.Itoa(perPage))

	var out []T
	page := 1
	for {
		q.Set("page", strconv.Itoa(page))
		var env pageEnvelope[T]
		if err := c.Get(ctx, path, q, &env); err != nil {
			return nil, err
		}
		out = append(out, env.Data...)
		if env.NextPage == nil {
			return out, nil
		}
		if *env.NextPage <= page {
			return nil, fmt.Errorf("planetscale API %s: next page %d does not advance past page %d", path, *env.NextPage, page)
		}
		page = *env.NextPage
	}
}

// cursorEnvelope is the envelope of cursor-paginated endpoints (the audit log).
type cursorEnvelope[T any] struct {
	Data      []T     `json:"data"`
	HasNext   bool    `json:"has_next"`
	CursorEnd *string `json:"cursor_end"`
}

// AuditLogWindow bounds what AuditLog reads.
type AuditLogWindow struct {
	// Since drops entries created before it, and stops paging once a page
	// reaches it. The audit log is returned newest first.
	Since time.Time
	// Max caps the number of entries read.
	Max int
}

// AuditLog reads the organization's audit log, newest first, within window.
// truncated reports that window.Max cut the read short while the window held
// more entries.
func (c *PlanetscaleConnection) AuditLog(ctx context.Context, window AuditLogWindow) (entries []AuditLogEntry, truncated bool, err error) {
	path := "/organizations/" + url.PathEscape(c.organization) + "/audit-log"
	q := url.Values{}
	q.Set("limit", strconv.Itoa(perPage))

	var out []AuditLogEntry
	seen := map[string]bool{}
	for {
		var env cursorEnvelope[AuditLogEntry]
		if err := c.Get(ctx, path, q, &env); err != nil {
			return nil, false, err
		}
		reachedSince := false
		for i, e := range env.Data {
			if e.before(window.Since) {
				reachedSince = true
				continue
			}
			out = append(out, e)
			if window.Max > 0 && len(out) >= window.Max {
				return out, moreInWindow(env.Data[i+1:], window.Since, env.HasNext), nil
			}
		}
		hasCursor := env.CursorEnd != nil && *env.CursorEnd != ""
		if reachedSince || !env.HasNext || !hasCursor {
			return out, false, nil
		}
		if seen[*env.CursorEnd] {
			return nil, false, fmt.Errorf("planetscale API %s: cursor %q does not advance", path, *env.CursorEnd)
		}
		seen[*env.CursorEnd] = true
		q.Set("starting_after", *env.CursorEnd)
	}
}

func (e *AuditLogEntry) before(t time.Time) bool {
	return e.CreatedAt != nil && e.CreatedAt.Before(t)
}

// moreInWindow reports whether the audit log holds entries within the window
// past the ones read: an unread entry of the page, or a next page when the
// page did not reach the window's start.
func moreInWindow(rest []AuditLogEntry, since time.Time, hasNext bool) bool {
	// The log is newest first, so the next unread entry decides.
	if len(rest) > 0 {
		return !rest[0].before(since)
	}
	return hasNext
}

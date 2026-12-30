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

// APIError captures a non-2xx response from the Zendesk API.
type APIError struct {
	StatusCode int
	Path       string
	Message    string
	// RetryAfter is the server's Retry-After, when it sent one.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("zendesk API %s: %d (%s)", e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("zendesk API %s: %d", e.Path, e.StatusCode)
}

// IsNotFound reports whether err is a 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// oauthScopes names the OAuth scope each API path needs, so a refusal tells
// the user what to grant. An email and API token carries the permissions of
// its user instead; the scope still names the area.
var oauthScopes = []struct {
	prefix string
	scope  string
}{
	{"/api/v2/security_settings", "security:read"},
	{"/api/v2/remote_authentications", "security:read"},
	{"/api/v2/account/settings", "account_settings:read"},
	{"/api/v2/custom_roles", "users:read"},
	{"/api/v2/group_memberships", "groups:read"},
	{"/api/v2/groups", "groups:read"},
	{"/api/v2/users", "users:read"},
	{"/api/v2/organizations", "organizations:read"},
	{"/api/v2/oauth/", "read"},
	{"/api/v2/webhooks", "webhooks:read"},
	{"/api/v2/triggers", "triggers:read"},
	{"/api/v2/automations", "automations:read"},
	{"/api/v2/audit_logs", "auditlogs:read"},
}

// OAuthScope returns the OAuth scope that reads path, or "" when unknown.
func OAuthScope(path string) string {
	for _, s := range oauthScopes {
		if strings.HasPrefix(path, s.prefix) {
			return s.scope
		}
	}
	return ""
}

// Classify wraps a refused API call in the matching error kind (ADR 046) and
// returns any other error unchanged.
func Classify(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized:
		// A rejected credential fails every later call the same way.
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case apiErr.StatusCode == http.StatusForbidden:
		if scope := OAuthScope(apiErr.Path); scope != "" {
			return llx.Forbidden(err, llx.WithPermissions(scope))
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

// Get performs a GET against the Zendesk API and decodes the JSON body into
// out. Errors are classified.
func (c *ZendeskConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.do(ctx, path, query)
	if err != nil {
		return Classify(err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("zendesk API %s: decode response: %w", path, err))
	}
	return nil
}

// Retry limits. A 429 is retried up to maxRateLimitRetries times, waiting out
// its Retry-After, as long as the waits of one request stay within the
// connection's retry budget. A 502, 503 or 504 is retried maxServerRetries
// times with exponential backoff. Every call is a read, so retrying is safe.
const (
	maxRateLimitRetries = 3
	maxServerRetries    = 2
)

// maxBodyBytes caps how much of one response is read. A variable so tests can
// lower it.
var maxBodyBytes = 64 << 20

// isTransientServerError reports whether status is a gateway or availability
// error worth retrying.
func isTransientServerError(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

func (c *ZendeskConnection) do(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	var waited time.Duration
	rateLimited, serverErrors := 0, 0
	for {
		body, err := c.doOnce(ctx, u, path)
		var apiErr *APIError
		if err == nil || !errors.As(err, &apiErr) {
			return body, err
		}

		var wait time.Duration
		switch {
		case apiErr.StatusCode == http.StatusTooManyRequests:
			if rateLimited >= maxRateLimitRetries {
				return nil, err
			}
			rateLimited++
			wait = apiErr.RetryAfter
			if wait <= 0 {
				wait = time.Duration(rateLimited) * c.retryBackoff
			}
		case isTransientServerError(apiErr.StatusCode):
			if serverErrors >= maxServerRetries {
				return nil, err
			}
			wait = c.retryBackoff << serverErrors
			if apiErr.RetryAfter > wait {
				wait = apiErr.RetryAfter
			}
			serverErrors++
		default:
			return nil, err
		}
		if waited+wait > c.maxRetryWait {
			return nil, err
		}
		waited += wait

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (c *ZendeskConnection) doOnce(ctx context.Context, u, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", c.authHeader)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("zendesk API %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBodyBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("zendesk API %s: read response: %w", path, err)
	}
	if len(body) > maxBodyBytes {
		return nil, llx.MalformedData(fmt.Errorf("zendesk API %s: response larger than %d bytes", path, maxBodyBytes))
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path, Message: errorMessage(body)}
		if s := resp.Header.Get("Retry-After"); s != "" {
			if secs, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && secs >= 0 {
				apiErr.RetryAfter = time.Duration(secs) * time.Second
			}
		}
		return nil, apiErr
	}
	return body, nil
}

// errorMessage pulls a readable message out of the error envelopes Zendesk
// uses: {"error": "...", "description": "..."}, {"error": {"title", "message"}}
// and {"errors": [{"title", "detail"}]}.
func errorMessage(body []byte) string {
	var env struct {
		Error       json.RawMessage `json:"error"`
		Description string          `json:"description"`
		Errors      []struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &env) != nil {
		return ""
	}
	parts := []string{}
	if len(env.Error) > 0 {
		var s string
		var obj struct {
			Title   string `json:"title"`
			Message string `json:"message"`
		}
		if json.Unmarshal(env.Error, &s) == nil && s != "" {
			parts = append(parts, s)
		} else if json.Unmarshal(env.Error, &obj) == nil {
			if obj.Title != "" {
				parts = append(parts, obj.Title)
			}
			if obj.Message != "" {
				parts = append(parts, obj.Message)
			}
		}
	}
	if env.Description != "" {
		parts = append(parts, env.Description)
	}
	for _, e := range env.Errors {
		if e.Title != "" {
			parts = append(parts, e.Title)
		}
		if e.Detail != "" {
			parts = append(parts, e.Detail)
		}
	}
	return strings.Join(parts, ": ")
}

// pageEnvelope holds the pagination fields of a list response. Cursor
// pagination answers with meta and links; offset pagination with next_page.
type pageEnvelope struct {
	Meta *struct {
		HasMore     bool   `json:"has_more"`
		AfterCursor string `json:"after_cursor"`
	} `json:"meta"`
	NextPage *string `json:"next_page"`
}

// ListOptions tunes GetList.
type ListOptions struct {
	// NoCursor leaves out page[size], for endpoints that do not paginate.
	NoCursor bool
	// MaxItems stops after this many items when greater than zero. Stopping
	// early while the API has more is logged as a warning and reported
	// through Truncated.
	MaxItems int
	// Truncated, when set, is set to true if MaxItems cut the list short.
	Truncated *bool
}

// GetList reads every page of a list endpoint and returns the elements under
// key. It asks for cursor pagination (page[size]=100) and follows
// meta.after_cursor while meta.has_more is true; an endpoint that answers with
// offset pagination instead is followed through next_page. A cursor or next
// page that does not advance is an error: the list would be incomplete.
func GetList[T any](ctx context.Context, c *ZendeskConnection, path string, query url.Values, key string, opts ListOptions) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = append([]string(nil), v...)
	}
	if !opts.NoCursor {
		q.Set("page[size]", "100")
	}

	var results []T
	seen := map[string]bool{}
	for {
		body, err := c.do(ctx, path, q)
		if err != nil {
			return nil, Classify(err)
		}

		// One pass over the body: the elements and the pagination fields
		// are read from the top-level keys.
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(body, &envelope); err != nil {
			return nil, llx.MalformedData(fmt.Errorf("zendesk API %s: decode response: %w", path, err))
		}
		if raw, ok := envelope[key]; ok && len(raw) > 0 && string(raw) != "null" {
			var page []T
			if err := json.Unmarshal(raw, &page); err != nil {
				return nil, llx.MalformedData(fmt.Errorf("zendesk API %s: decode %q: %w", path, key, err))
			}
			results = append(results, page...)
		}

		var pg pageEnvelope
		if raw, ok := envelope["meta"]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &pg.Meta); err != nil {
				return nil, llx.MalformedData(fmt.Errorf("zendesk API %s: decode pagination: %w", path, err))
			}
		}
		if raw, ok := envelope["next_page"]; ok {
			if err := json.Unmarshal(raw, &pg.NextPage); err != nil {
				return nil, llx.MalformedData(fmt.Errorf("zendesk API %s: decode pagination: %w", path, err))
			}
		}

		next, hasNext, nextErr := nextQuery(pg, q)
		if opts.MaxItems > 0 && len(results) >= opts.MaxItems {
			if len(results) > opts.MaxItems || hasNext || nextErr != nil {
				log.Warn().Str("path", path).Int("limit", opts.MaxItems).
					Msg("zendesk> list has more entries than the limit, returning the first ones only")
				if opts.Truncated != nil {
					*opts.Truncated = true
				}
			}
			return results[:opts.MaxItems], nil
		}
		if nextErr != nil {
			return nil, llx.MalformedData(fmt.Errorf("zendesk API %s: %w after %d results; the list would be incomplete", path, nextErr, len(results)))
		}
		if !hasNext {
			return results, nil
		}
		sig := next.Encode()
		if seen[sig] {
			return nil, llx.MalformedData(fmt.Errorf("zendesk API %s: the server repeated a page after %d results; the list would be incomplete", path, len(results)))
		}
		seen[sig] = true
		q = next
	}
}

// nextQuery returns the query of the following page, or false on the last. It
// fails when the answer announces another page but does not say how to reach it.
func nextQuery(pg pageEnvelope, current url.Values) (url.Values, bool, error) {
	if pg.Meta != nil {
		if !pg.Meta.HasMore {
			return nil, false, nil
		}
		if pg.Meta.AfterCursor == "" || pg.Meta.AfterCursor == current.Get("page[after]") {
			return nil, false, errors.New("the server announced another page without a new cursor")
		}
		next := url.Values{}
		for k, v := range current {
			next[k] = append([]string(nil), v...)
		}
		next.Set("page[after]", pg.Meta.AfterCursor)
		return next, true, nil
	}
	if pg.NextPage != nil && *pg.NextPage != "" {
		u, err := url.Parse(*pg.NextPage)
		if err != nil {
			return nil, false, fmt.Errorf("cannot read the address of the next page: %w", err)
		}
		return u.Query(), true, nil
	}
	return nil, false, nil
}

// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// APIError captures a non-2xx response from the Doppler API.
type APIError struct {
	StatusCode int
	Path       string
	Messages   []string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if len(e.Messages) > 0 {
		return fmt.Sprintf("doppler API %s: %d (%s)", e.Path, e.StatusCode, strings.Join(e.Messages, "; "))
	}
	return fmt.Sprintf("doppler API %s: %d %s", e.Path, e.StatusCode, http.StatusText(e.StatusCode))
}

// IsNotFound reports whether err is a 404 response from the Doppler API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// Classify wraps an API error in the matching error kind (ADR 046) and returns
// any other error unchanged. An error that already has a kind, or that the
// token exchange left unclassified on purpose, is returned as is.
func Classify(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
		return err
	}
	var exchErr *exchangeError
	if errors.As(err, &exchErr) {
		return err
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case apiErr.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err)
	case apiErr.StatusCode == http.StatusNotFound:
		// The project, config or other object the request names does not
		// exist (anymore), so the field cannot be answered.
		return llx.NotFound(err)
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

// Retry budget. A rate-limited request (429) is retried up to
// maxRateLimitRetries times, honouring Retry-After; a gateway error (502, 503,
// 504) up to maxServerRetries times with exponential backoff. The waits of one
// request never add up to more than maxRetryWait: a retry that would cross it
// is not made and the last error is returned.
const (
	maxRateLimitRetries = 3
	maxServerRetries    = 2
	maxRetryWait        = 60 * time.Second
	defaultRetryBackoff = time.Second
)

// maxResponseBytes bounds how much of a response body is read.
const maxResponseBytes = 64 << 20

// Get performs a GET against the Doppler API and decodes the JSON body into
// out. Errors are classified (see Classify).
func (c *DopplerConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.do(ctx, path, query)
	if err != nil {
		return Classify(err)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("doppler API %s: decode response: %w", path, err))
	}
	return nil
}

func (c *DopplerConnection) do(ctx context.Context, path string, query url.Values) ([]byte, error) {
	reauthenticated := false
	for {
		used, err := c.accessToken(ctx)
		if err != nil {
			return nil, err
		}
		body, err := c.withRetry(ctx, func() ([]byte, error) {
			return c.doOnce(ctx, path, query, used)
		})
		// A token exchanged through a service account identity can be revoked
		// or expire early. Exchange once more and repeat the request once.
		var apiErr *APIError
		if c.wif != nil && !reauthenticated && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
			reauthenticated = true
			if _, err := c.wif.get(ctx, c, used); err != nil {
				return nil, err
			}
			continue
		}
		return body, err
	}
}

// withRetry runs attempt and repeats it after a rate limit or gateway error
// (see retryDelay).
func (c *DopplerConnection) withRetry(ctx context.Context, attempt func() ([]byte, error)) ([]byte, error) {
	var waited time.Duration
	for n := 0; ; n++ {
		body, err := attempt()
		wait, retry := c.retryDelay(err, n)
		if !retry || waited+wait > maxRetryWait {
			return body, err
		}
		waited += wait
		if err := c.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// retryDelay decides whether the failed attempt (counted from 0) is retried
// and how long to wait before the retry.
func (c *DopplerConnection) retryDelay(err error, attempt int) (time.Duration, bool) {
	var apiErr *APIError
	if err == nil || !errors.As(err, &apiErr) {
		return 0, false
	}
	backoff := c.retryBackoff
	if backoff <= 0 {
		backoff = defaultRetryBackoff
	}
	switch apiErr.StatusCode {
	case http.StatusTooManyRequests:
		if attempt >= maxRateLimitRetries {
			return 0, false
		}
		if apiErr.RetryAfter > 0 {
			return apiErr.RetryAfter, true
		}
		return backoff << attempt, true
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if attempt >= maxServerRetries {
			return 0, false
		}
		return backoff << attempt, true
	}
	return 0, false
}

func (c *DopplerConnection) sleep(ctx context.Context, d time.Duration) error {
	if c.sleepFn != nil {
		return c.sleepFn(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *DopplerConnection) doOnce(ctx context.Context, path string, query url.Values, token string) ([]byte, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	return c.send(ctx, http.MethodGet, path, u, token, nil)
}

// parseRetryAfter reads a Retry-After header given in seconds.
func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// maxPages stops a list whose pagination never terminates.
const maxPages = 1000

// PerPage is the page size requested from list endpoints. Without per_page
// the API returns 20 elements a page.
const PerPage = 100

// GetPages walks a page-numbered Doppler list endpoint and collects every
// element under key. It requests PerPage elements a page unless query sets
// per_page. It stops at the first empty page, at a page identical to the
// previous one (an endpoint that ignores the page parameter), or after limit
// pages when limit is positive. A short page does not end the walk: an
// endpoint that ignores per_page answers with its own, smaller page size.
func GetPages[T any](ctx context.Context, c *DopplerConnection, path string, query url.Values, key string, limit int) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	if q.Get("per_page") == "" {
		q.Set("per_page", strconv.Itoa(PerPage))
	}

	var results []T
	var prev json.RawMessage
	for page := 1; ; page++ {
		if page > maxPages {
			return nil, fmt.Errorf("doppler API %s: pagination did not end after %d pages", path, maxPages)
		}
		q.Set("page", strconv.Itoa(page))

		var envelope map[string]json.RawMessage
		if err := c.Get(ctx, path, q, &envelope); err != nil {
			return nil, err
		}
		raw := envelope[key]
		if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			break
		}
		if prev != nil && bytes.Equal(raw, prev) {
			break
		}
		var items []T
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, llx.MalformedData(fmt.Errorf("doppler API %s: decode %q: %w", path, key, err))
		}
		if len(items) == 0 {
			break
		}
		results = append(results, items...)
		prev = raw
		if limit > 0 && page >= limit {
			break
		}
	}
	return results, nil
}

// Me describes the token the connection authenticates with
// (GET /v3/me).
type Me struct {
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	CreatedAt  Time   `json:"created_at"`
	LastSeenAt Time   `json:"last_seen_at"`
	Workplace  struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"workplace"`
}

// Me returns the authenticated token and its workplace. A successful answer
// is kept for the connection; a failed call is not, so a later call retries.
func (c *DopplerConnection) Me(ctx context.Context) (*Me, error) {
	c.meLock.Lock()
	defer c.meLock.Unlock()
	if c.me != nil {
		return c.me, nil
	}
	var me Me
	if err := c.Get(ctx, "/v3/me", nil, &me); err != nil {
		return nil, err
	}
	c.me = &me
	return c.me, nil
}

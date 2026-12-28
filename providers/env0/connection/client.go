// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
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

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// APIError captures a non-2xx response from the env0 API.
type APIError struct {
	StatusCode int
	Message    string
	Path       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("env0 API %s: %d (%s)", e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("env0 API %s: %d", e.Path, e.StatusCode)
}

func statusOf(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

// IsNotFound reports whether err is a 404 response.
func IsNotFound(err error) bool {
	return statusOf(err) == http.StatusNotFound
}

// Classify wraps a refused or failed API call in the matching error kind
// (ADR 046) and returns any other error, a classified one included, unchanged.
func Classify(err error) error {
	if llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
		return err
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

// Get performs a GET against the env0 API and decodes the JSON body into out.
// Nothing is cached here: the resources memoize the decoded organization
// lists they share (Env0Connection.Memo), and a per-item read is made once
// by the resource field that needs it.
func (c *Env0Connection) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.do(ctx, http.MethodGet, path, query, nil)
	if err != nil {
		return err
	}
	return decode(path, body, out)
}

// Post performs a POST that only reads, such as the custom flow assignment
// lookup, and decodes the JSON body into out.
func (c *Env0Connection) Post(ctx context.Context, path string, payload any, out any) error {
	reqBody, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	body, err := c.do(ctx, http.MethodPost, path, nil, reqBody)
	if err != nil {
		return err
	}
	return decode(path, body, out)
}

func decode(path string, body []byte, out any) error {
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("env0 API %s: decode response: %w", path, err))
	}
	return nil
}

// maxBodyBytes bounds one response body, so a runaway answer cannot exhaust
// the provider's memory.
const maxBodyBytes = 64 << 20

// Retry policy. env0 limits API keys to 1000 requests per 60 seconds and
// answers 429 beyond that. Every call the provider makes only reads, so a
// rate-limited or briefly unavailable request is safe to send again.
const (
	// defaultRetryBudget caps the total time one request waits between
	// attempts.
	defaultRetryBudget = 60 * time.Second
	// defaultRetryBase is the first backoff step; each further step doubles.
	defaultRetryBase = 500 * time.Millisecond
	// transientRetries is how often a 502, 503 or 504 is retried.
	transientRetries = 2
)

func isTransient(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// do sends a request, retrying a 429 for as long as the retry budget lasts
// (honouring Retry-After) and a 502/503/504 up to transientRetries times with
// exponential backoff. The last error is returned when the retries run out.
func (c *Env0Connection) do(ctx context.Context, method, path string, query url.Values, reqBody []byte) ([]byte, error) {
	base, budget := c.retryBase, c.retryBudget
	if base <= 0 {
		base = defaultRetryBase
	}
	if budget <= 0 {
		budget = defaultRetryBudget
	}
	var waited time.Duration
	transient := 0
	for attempt := 0; ; attempt++ {
		body, err := c.doOnce(ctx, method, path, query, reqBody)
		if err == nil {
			return body, nil
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			return nil, err
		}
		var wait time.Duration
		switch {
		case apiErr.StatusCode == http.StatusTooManyRequests:
			wait = apiErr.RetryAfter
			if wait <= 0 {
				wait = base << min(attempt, 6)
			}
		case isTransient(apiErr.StatusCode) && transient < transientRetries:
			transient++
			wait = base << (transient - 1)
		default:
			return nil, err
		}
		if waited+wait > budget {
			return nil, err
		}
		waited += wait
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, err
		case <-timer.C:
		}
	}
}

func (c *Env0Connection) doOnce(ctx context.Context, method, path string, query url.Values, reqBody []byte) ([]byte, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	var rd io.Reader
	if reqBody != nil {
		rd = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.apiKey, c.apiSecret)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("env0 API %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("env0 API %s: read response: %w", path, err)
	}
	if len(body) > maxBodyBytes {
		return nil, fmt.Errorf("env0 API %s: response exceeds %d bytes", path, maxBodyBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Path:       path,
			Message:    errorMessage(body),
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		}
	}

	return body, nil
}

// parseRetryAfter reads a Retry-After header in seconds or as an HTTP date.
// An absent or past value is zero.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// errorMessage extracts a readable message from an error body. env0 answers
// with either {"message": "..."} or a bare string.
func errorMessage(body []byte) string {
	var envelope struct {
		Message any `json:"message"`
	}
	if json.Unmarshal(body, &envelope) == nil && envelope.Message != nil {
		switch m := envelope.Message.(type) {
		case string:
			return m
		default:
			b, _ := json.Marshal(m)
			return string(b)
		}
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// pageLimit is the page size for offset-paginated endpoints; it is the
// largest page env0 serves.
const pageLimit = 100

// maxPages bounds pagination so an endpoint that ignores the offset cannot
// loop forever. Reaching it is an error, not a silently short list.
var maxPages = 1000

func errTooManyPages(path string) error {
	return fmt.Errorf("env0 API %s: more than %d pages of %d records, stopped reading", path, maxPages, pageLimit)
}

// GetOffsetPaged follows limit/offset pagination, as used by the environment
// list: it asks for pages of pageLimit records and stops at a short page.
// idOf returns a record's identifier; a page that starts with the same record
// as the previous one means the endpoint ignored the offset, and the loop
// stops instead of collecting the same records again.
func GetOffsetPaged[T any](ctx context.Context, c *Env0Connection, path string, query url.Values, idOf func(*T) string) ([]T, error) {
	var all []T
	prevFirst := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, errTooManyPages(path)
		}
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		q.Set("limit", strconv.Itoa(pageLimit))
		q.Set("offset", strconv.Itoa(len(all)))

		var records []T
		if err := c.Get(ctx, path, q, &records); err != nil {
			return nil, err
		}
		if len(records) == 0 {
			break
		}
		first := idOf(&records[0])
		if page > 0 && first != "" && first == prevFirst {
			break
		}
		prevFirst = first
		all = append(all, records...)
		if len(records) < pageLimit {
			break
		}
	}
	return all, nil
}

// GetKeyPaged follows the nextPageKey pagination of the team list. The
// endpoint answers either with a bare array (one page) or with
// {"<key>": [...], "nextPageKey": "..."}. A key that comes back unchanged ends
// the loop.
func GetKeyPaged[T any](ctx context.Context, c *Env0Connection, path string, query url.Values, key string) ([]T, error) {
	var all []T
	sent := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, errTooManyPages(path)
		}
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		q.Set("limit", strconv.Itoa(pageLimit))
		if sent != "" {
			q.Set("offset", sent)
		}

		var raw json.RawMessage
		if err := c.Get(ctx, path, q, &raw); err != nil {
			return nil, err
		}
		records, next, err := decodeKeyPage[T](raw, key)
		if err != nil {
			return nil, llx.MalformedData(fmt.Errorf("env0 API %s: %w", path, err))
		}
		all = append(all, records...)
		if next == "" || next == sent {
			break
		}
		sent = next
	}
	return all, nil
}

func decodeKeyPage[T any](raw json.RawMessage, key string) ([]T, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var records []T
		err := json.Unmarshal(trimmed, &records)
		return records, "", err
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, "", err
	}
	var records []T
	if r, ok := envelope[key]; ok && !bytes.Equal(bytes.TrimSpace(r), []byte("null")) {
		if err := json.Unmarshal(r, &records); err != nil {
			return nil, "", err
		}
	}
	next := ""
	if r, ok := envelope["nextPageKey"]; ok {
		_ = json.Unmarshal(r, &next)
	}
	return records, next, nil
}

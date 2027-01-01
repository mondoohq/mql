// Copyright Mondoo, Inc. 2024, 2027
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

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// APIError captures a non-2xx response from the Docker Hub API.
type APIError struct {
	StatusCode int
	Path       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("docker hub API %s: %d (%s)", e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("docker hub API %s: %d", e.Path, e.StatusCode)
}

// StatusCode returns the HTTP status of err, or 0 when err is not an API
// response (a transport failure, a decode error).
func StatusCode(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

// IsNotFound reports whether err is a 404 response.
func IsNotFound(err error) bool {
	return StatusCode(err) == http.StatusNotFound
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
		return llx.Unauthenticated(err)
	case apiErr.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err)
	case apiErr.StatusCode == http.StatusTooManyRequests:
		if apiErr.RetryAfter > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err)
	case apiErr.StatusCode == http.StatusNotImplemented:
		// The Sandboxes API answers 501 for an operation this deployment
		// does not serve.
		return llx.NotApplicable(err)
	case apiErr.StatusCode >= 500:
		return plugin.ClassifyHTTPStatus(err, apiErr.StatusCode, nil)
	}
	return err
}

// errorMessage pulls a human-readable message out of an error body. Docker Hub
// answers with {"message": ...}, {"detail": ...} or {"errinfo": ...}
// depending on the endpoint, the AI Governance API with
// {"error": {"code": ..., "message": ...}}.
func errorMessage(body []byte) string {
	// Decoded loosely: the same keys carry other types on some endpoints
	// (the audit log 429 answers with "error": false).
	var envelope map[string]any
	if json.Unmarshal(body, &envelope) != nil {
		return ""
	}
	for _, key := range []string{"message", "detail", "error"} {
		if m, ok := envelope[key].(string); ok && m != "" {
			return m
		}
	}
	// The AI Governance API answers with {"error": {"code": ..., "message": ...}}.
	if e, ok := envelope["error"].(map[string]any); ok {
		code, _ := e["code"].(string)
		msg, _ := e["message"].(string)
		switch {
		case code != "" && msg != "":
			return code + ": " + msg
		case msg != "":
			return msg
		default:
			return code
		}
	}
	return ""
}

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// retryAfter reads how long a 429 asks to wait: Retry-After, or else the
// X-RateLimit-Reset epoch Docker Hub sends with its rate limit headers.
func retryAfter(h http.Header) time.Duration {
	if d := parseRetryAfter(h.Get("Retry-After")); d > 0 {
		return d
	}
	if reset, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil && reset > 0 {
		if d := time.Until(time.Unix(reset, 0)); d > 0 {
			return d
		}
	}
	return 0
}

// Retry bounds. A 429 is retried after the wait the server asks for (or an
// exponential backoff when it names none) until the waits of one request add
// up to maxRateLimitWait. A 502, 503 or 504 is retried maxServerRetries times
// with exponential backoff. Every call the provider makes is a read, so a
// retry never repeats a change.
const (
	maxRateLimitWait = 60 * time.Second
	maxServerRetries = 2
	// maxBodySize bounds a response body read into memory.
	maxBodySize = 64 << 20
)

// retryBaseDelay is the first backoff step; tests shorten it.
var retryBaseDelay = time.Second

// sleep waits for d or until ctx is done; tests replace it.
var sleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryDelay decides whether a response is retried and after how long.
// attempt counts the retries already made for this kind of failure, waited
// the time already spent waiting on 429s.
func retryDelay(status int, header http.Header, attempt int, waited time.Duration) (time.Duration, bool) {
	backoff := retryBaseDelay << attempt
	switch status {
	case http.StatusTooManyRequests:
		d := retryAfter(header)
		if d <= 0 {
			d = backoff
		}
		if waited+d > maxRateLimitWait {
			return 0, false
		}
		return d, true
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if attempt >= maxServerRetries {
			return 0, false
		}
		return backoff, true
	}
	return 0, false
}

// send issues the request newReq builds and reads the body, retrying a 429
// or a 502/503/504 within the bounds above. A non-2xx answer that is not
// retried, or whose retries ran out, is returned as an *APIError.
func (c *DockercloudConnection) send(ctx context.Context, path string, newReq func() (*http.Request, error)) ([]byte, int, error) {
	var waited time.Duration
	rateLimited, serverErrors := 0, 0
	for {
		req, err := newReq()
		if err != nil {
			return nil, 0, err
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return nil, 0, fmt.Errorf("docker hub API %s: %w", path, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
		resp.Body.Close()
		if err != nil {
			return nil, resp.StatusCode, fmt.Errorf("docker hub API %s: read response: %w", path, err)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return body, resp.StatusCode, nil
		}

		attempt := serverErrors
		if resp.StatusCode == http.StatusTooManyRequests {
			attempt = rateLimited
		}
		if d, ok := retryDelay(resp.StatusCode, resp.Header, attempt, waited); ok {
			log.Debug().Str("path", path).Int("status", resp.StatusCode).Dur("wait", d).Msg("dockercloud> retrying request")
			if err := sleep(ctx, d); err != nil {
				return nil, resp.StatusCode, err
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				rateLimited++
				waited += d
			} else {
				serverErrors++
			}
			continue
		}
		return nil, resp.StatusCode, &APIError{
			StatusCode: resp.StatusCode,
			Path:       path,
			Message:    errorMessage(body),
			RetryAfter: retryAfter(resp.Header),
		}
	}
}

// authenticate exchanges the access token for a short-lived bearer token.
func (c *DockercloudConnection) authenticate(ctx context.Context) (string, error) {
	payload, err := json.Marshal(map[string]string{
		"identifier": c.username,
		"secret":     c.secret,
	})
	if err != nil {
		return "", err
	}
	// The token exchange is a POST, but it changes nothing: retrying it only
	// issues another short-lived token.
	body, _, err := c.send(ctx, authPath, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+authPath, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return "", err
	}

	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("docker hub API %s: decode response: %w", authPath, err)
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("docker hub API %s: response carries no access token", authPath)
	}
	return out.AccessToken, nil
}

// bearer returns the cached bearer token, exchanging the access token for a
// new one when there is none or when stale is the token that was just refused.
func (c *DockercloudConnection) bearer(ctx context.Context, stale string) (string, error) {
	c.jwtMu.Lock()
	defer c.jwtMu.Unlock()
	if c.jwt != "" && c.jwt != stale {
		return c.jwt, nil
	}
	tok, err := c.authenticate(ctx)
	if err != nil {
		return "", err
	}
	c.jwt = tok
	return tok, nil
}

// Get performs a GET against the Docker Hub API and decodes the JSON body into
// out. path may be a full URL (a pagination link) on the API host.
func (c *DockercloudConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	return c.getJSON(ctx, c.baseURL, path, query, out)
}

// GetSandboxes performs a GET against the Docker Sandboxes API, which takes
// the same bearer token as the Docker Hub API.
func (c *DockercloudConnection) GetSandboxes(ctx context.Context, path string, query url.Values, out any) error {
	return c.getJSON(ctx, c.sandboxesBaseURL, path, query, out)
}

func (c *DockercloudConnection) getJSON(ctx context.Context, base, path string, query url.Values, out any) error {
	body, err := c.get(ctx, base, path, query)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("docker hub API %s: decode response: %w", path, err)
	}
	return nil
}

func (c *DockercloudConnection) get(ctx context.Context, baseURL, path string, query url.Values) ([]byte, error) {
	u, err := resolve(baseURL, path, query)
	if err != nil {
		return nil, err
	}

	tok, err := c.bearer(ctx, "")
	if err != nil {
		return nil, err
	}
	body, status, err := c.do(ctx, u, path, tok)
	if status == http.StatusUnauthorized {
		// The bearer token is short-lived. Exchange once more and retry.
		tok, err = c.bearer(ctx, tok)
		if err != nil {
			return nil, err
		}
		body, _, err = c.do(ctx, u, path, tok)
	}
	return body, err
}

// resolve builds the request URL. A pagination link is accepted only when it
// points at the API host, so the bearer token never leaves it.
func resolve(baseURL, path string, query url.Values) (string, error) {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		next, err := url.Parse(path)
		if err != nil {
			return "", err
		}
		base, err := url.Parse(baseURL)
		if err != nil {
			return "", err
		}
		if next.Host != base.Host {
			return "", fmt.Errorf("docker hub API: refusing pagination link to another host %q", next.Host)
		}
		next.Scheme = base.Scheme
		return next.String(), nil
	}
	u := baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	return u, nil
}

func (c *DockercloudConnection) do(ctx context.Context, u, path, tok string) ([]byte, int, error) {
	return c.send(ctx, path, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
}

// authPath exchanges an access token for a bearer token.
const authPath = "/v2/auth/token"

// maxPages bounds a pagination walk, so an API that keeps answering with a
// next link cannot hold the scan forever.
const maxPages = 1000

// pageSize is the page size requested from page-numbered list endpoints.
const pageSize = 100

// GetPaged walks a page-numbered list endpoint that answers with
// {"count": n, "next": url, "results": [...]}, collecting every result.
func GetPaged[T any](ctx context.Context, c *DockercloudConnection, path string, query url.Values) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	q.Set("page_size", strconv.Itoa(pageSize))

	var results []T
	next := path
	seen := map[string]bool{}
	for i := 0; next != ""; i++ {
		if i == maxPages {
			log.Warn().Str("path", path).Int("pages", maxPages).Int("results", len(results)).
				Msg("dockercloud> stopped paging at the page limit, the list is incomplete")
			break
		}
		var page struct {
			Next    *string `json:"next"`
			Results []T     `json:"results"`
		}
		var err error
		if i == 0 {
			err = c.Get(ctx, next, q, &page)
		} else {
			err = c.Get(ctx, next, nil, &page)
		}
		if err != nil {
			return nil, err
		}
		results = append(results, page.Results...)
		if page.Next == nil || *page.Next == "" || seen[*page.Next] {
			break
		}
		seen[*page.Next] = true
		next = *page.Next
	}
	return results, nil
}

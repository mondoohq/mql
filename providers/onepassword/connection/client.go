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

	"go.mondoo.com/mql/llx"
	"golang.org/x/oauth2"
)

// userAgent identifies this integration, as the Users API asks for.
const userAgent = "mql-onepassword/1"

// maxErrorBody caps how much of an error response is kept in the message.
const maxErrorBody = 512

// maxResponseBody caps how much of a response body is read. The largest
// pages (1,000 audit events or users) are a few MB; a larger body is not one
// of these APIs answering.
const maxResponseBody = 64 << 20

const (
	// maxRateLimitWait caps the total time one request waits for rate
	// limits (429) before the 429 is returned.
	maxRateLimitWait = 60 * time.Second
	// maxGatewayRetries is how often a 502, 503 or 504 is retried.
	maxGatewayRetries = 2
	// retryBaseDelay is the first backoff delay; it doubles per retry.
	retryBaseDelay = 500 * time.Millisecond
)

// APIClient is a minimal read-only JSON client for one 1Password API.
type APIClient struct {
	name       string
	baseURL    string
	httpClient *http.Client
	// sleep waits between retries; tests replace it.
	sleep func(ctx context.Context, d time.Duration) error
}

// NewAPIClient wraps an already-authenticated HTTP client.
func NewAPIClient(name, baseURL string, httpClient *http.Client) *APIClient {
	return &APIClient{name: name, baseURL: strings.TrimSuffix(baseURL, "/"), httpClient: httpClient, sleep: sleepCtx}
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

// APIError is a non-2xx response.
type APIError struct {
	API        string
	Path       string
	StatusCode int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := e.Message
	if e.Code != "" {
		msg = e.Code + ": " + msg
	}
	return fmt.Sprintf("1password %s API %s: %d %s", e.API, e.Path, e.StatusCode, strings.TrimSpace(msg))
}

// errorBody covers the error envelopes the 1Password APIs document:
// {"status":401,"message":"..."} (Connect), {"code":"...","message":"..."}
// (Users and Events API) and {"detail":"...","status":"404"} (SCIM, RFC 7644).
type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail"`
}

// Get issues a GET and decodes the JSON response into out. Every call of
// this client is a read, so rate limits (429) are retried after the time the
// server asks for, up to maxRateLimitWait in total, and gateway errors (502,
// 503, 504) up to maxGatewayRetries times with exponential backoff.
func (c *APIClient) Get(ctx context.Context, path string, query url.Values, out any) error {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var waited time.Duration
	gatewayRetries := 0
	for attempt := 0; ; attempt++ {
		body, err := c.get(ctx, path, u)
		if err == nil {
			if err := json.Unmarshal(body, out); err != nil {
				return llx.MalformedData(fmt.Errorf("1password %s API %s: decode response: %w", c.name, path, err))
			}
			return nil
		}
		wait, retry := c.retryDelay(err, attempt, waited, &gatewayRetries)
		if !retry {
			return err
		}
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
		waited += wait
	}
}

// retryDelay decides whether a failed request is retried and after how long.
func (c *APIClient) retryDelay(err error, attempt int, waited time.Duration, gatewayRetries *int) (time.Duration, bool) {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return 0, false
	}
	backoff := retryBaseDelay << min(attempt, 6)
	switch apiErr.StatusCode {
	case http.StatusTooManyRequests:
		wait := apiErr.RetryAfter
		if wait <= 0 {
			wait = backoff
		}
		if waited+wait > maxRateLimitWait {
			return 0, false
		}
		return wait, true
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if *gatewayRetries >= maxGatewayRetries {
			return 0, false
		}
		*gatewayRetries++
		return backoff, true
	}
	return 0, false
}

// get issues one GET and returns the body of a 2xx response.
func (c *APIClient) get(ctx context.Context, path, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("1password %s API %s: %w", c.name, path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return nil, fmt.Errorf("1password %s API %s: read response: %w", c.name, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, newAPIError(c.name, path, resp, body)
	}
	if len(body) > maxResponseBody {
		return nil, llx.MalformedData(fmt.Errorf("1password %s API %s: response larger than %d bytes", c.name, path, maxResponseBody))
	}
	return body, nil
}

func newAPIError(api, path string, resp *http.Response, body []byte) *APIError {
	e := &APIError{API: api, Path: path, StatusCode: resp.StatusCode}
	var eb errorBody
	if json.Unmarshal(body, &eb) == nil {
		e.Code = eb.Code
		e.Message = firstNonEmpty(eb.Message, eb.Detail)
	}
	if e.Message == "" && e.Code == "" {
		s := strings.TrimSpace(string(body))
		if len(s) > maxErrorBody {
			s = s[:maxErrorBody]
		}
		e.Message = s
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			e.RetryAfter = time.Duration(secs) * time.Second
		}
	}
	return e
}

// Classify wraps a refused call in its ADR 046 error kind and returns any
// other error unchanged. permission names what the caller needs, for example
// the OAuth scope "users.view"; it may be empty.
func Classify(err error, permission string) error {
	// A refused OAuth token request (bad client ID or secret) surfaces
	// from the transport as *oauth2.RetrieveError.
	var tokErr *oauth2.RetrieveError
	if errors.As(err, &tokErr) && tokErr.Response != nil {
		switch tokErr.Response.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized:
			return llx.Unauthenticated(err)
		}
		return err
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	var opts []llx.ErrorOption
	if permission != "" {
		opts = append(opts, llx.WithPermissions(permission))
	}
	switch apiErr.StatusCode {
	case http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case http.StatusForbidden:
		return llx.Forbidden(err, opts...)
	case http.StatusTooManyRequests:
		if apiErr.RetryAfter > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err)
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return llx.Unavailable(err)
	}
	return err
}

// ErrNotConfigured is returned by a reader whose API has no credentials.
type ErrNotConfigured struct {
	What  string
	Flags string
}

func (e *ErrNotConfigured) Error() string {
	return fmt.Sprintf("reading %s needs %s", e.What, e.Flags)
}
